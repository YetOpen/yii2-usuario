<?php

/*
 * This file is part of the 2amigos/yii2-usuario project.
 *
 * (c) 2amigOS! <http://2amigos.us/>
 *
 * For the full copyright and license information, please view
 * the LICENSE file that was distributed with this source code.
 */

namespace Da\User\Service;

use Da\User\Helper\AuthHelper;
use Da\User\Model\ImpersonationLog;
use Da\User\Model\User;
use Da\User\Traits\ModuleAwareTrait;
use Yii;
use yii\base\InvalidConfigException;
use yii\db\Exception as DbException;
use yii\web\BadRequestHttpException;
use yii\web\ForbiddenHttpException;
use yii\web\HttpException;

/**
 * Lets an administrator act as another user through the REST API: the counterpart of
 * {@see SwitchIdentityService}, which swaps the web session, for clients that authenticate with
 * an access token.
 */
class ImpersonationService
{
    use ModuleAwareTrait;

    /**
     * @var AuthHelper
     */
    protected $authHelper;

    /**
     * @param AuthHelper $authHelper
     */
    public function __construct(AuthHelper $authHelper)
    {
        $this->authHelper = $authHelper;
    }

    /**
     * Refuses the impersonation unless `$impersonator` may act as `$user`.
     *
     * Another administrator can never be impersonated: their actions would be attributed to
     * somebody as powerful as the caller. It also makes nesting impossible, since the user being
     * impersonated is never allowed to impersonate.
     *
     * @param  User                    $impersonator
     * @param  User                    $user
     * @throws BadRequestHttpException when the user is the impersonator
     * @throws ForbiddenHttpException  in any other refused case
     */
    public function ensureAllowed(User $impersonator, User $user)
    {
        $this->ensureAdministrator($impersonator);

        if ((int)$impersonator->id === (int)$user->id) {
            throw new BadRequestHttpException(Yii::t('usuario', 'You cannot impersonate yourself.'));
        }
        if ($user->getIsBlocked()) {
            throw new ForbiddenHttpException(Yii::t('usuario', 'A blocked user cannot be impersonated.'));
        }
        if ($this->authHelper->isAdministrator($user)) {
            throw new ForbiddenHttpException(Yii::t('usuario', 'An administrator cannot be impersonated.'));
        }
    }

    /**
     * Refuses the request when the feature is off or the caller is not an active administrator.
     *
     * @param  User                   $impersonator
     * @throws ForbiddenHttpException
     */
    public function ensureAdministrator(User $impersonator)
    {
        if (!$this->getModule()->enableSwitchIdentities) {
            throw new ForbiddenHttpException(Yii::t('usuario', 'Switch identities is disabled.'));
        }
        // A token issued before the block still authenticates.
        if ($impersonator->getIsBlocked() || !$this->authHelper->isAdministrator($impersonator)) {
            throw new ForbiddenHttpException(Yii::t('usuario', 'User does not have sufficient permissions.'));
        }
    }

    /**
     * Records the impersonation and returns the access token to act as the user. An impersonation
     * that cannot be recorded does not start, and one whose token cannot be issued is not recorded.
     *
     * @param  User                   $impersonator
     * @param  User                   $user
     * @throws DbException            when the record cannot be written
     * @throws InvalidConfigException
     * @return string
     */
    public function start(User $impersonator, User $user)
    {
        $request = Yii::$app->getRequest();
        $log = new ImpersonationLog([
            'impersonator_id' => $impersonator->id,
            'user_id' => $user->id,
            'ip' => $this->getModule()->disableIpLogging ? '127.0.0.1' : $request->getUserIP(),
            'user_agent' => mb_substr((string)$request->getUserAgent(), 0, 255, 'UTF-8'),
        ]);

        return ImpersonationLog::getDb()->transaction(function () use ($impersonator, $user, $log) {
            if (!$log->save()) {
                throw new DbException('The impersonation could not be recorded.', $log->getErrors());
            }

            return $user->getImpersonationToken($impersonator, $log);
        });
    }

    /**
     * Whether a token issued for an impersonation may still be used: the administrator has not left
     * it, and could still start it now. An application whose tokens carry the log's id calls it when
     * it authenticates one, which is what makes them revocable.
     *
     * @param  int|string $logId the `ImpersonationLog` id the token carries
     * @param  User       $user  the user the token belongs to
     * @return bool
     */
    public function isActive($logId, User $user)
    {
        $log = ImpersonationLog::findOne(['id' => (int)$logId, 'user_id' => $user->id, 'ended_at' => null]);
        if ($log === null) {
            return false;
        }
        /** @var User|null $impersonator */
        $impersonator = $user::findOne(['id' => $log->impersonator_id]);
        if ($impersonator === null) {
            return false;
        }

        try {
            $this->ensureAllowed($impersonator, $user);
        } catch (HttpException $e) {
            return false;
        }

        return true;
    }

    /**
     * Marks as ended every impersonation the administrator still has open, on any device: their
     * tokens stop working where the application checks {@see isActive()}.
     *
     * @param  User $impersonator
     * @return int  how many were open
     */
    public function end(User $impersonator)
    {
        return ImpersonationLog::updateAll(
            ['ended_at' => time()],
            ['impersonator_id' => $impersonator->id, 'ended_at' => null]
        );
    }
}
