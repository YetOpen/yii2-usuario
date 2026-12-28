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

use Da\User\Model\User;
use Da\User\Module;
use Yii;
use yii\db\Expression;

/**
 * Limits the two factor authentication codes a user can try: after
 * Module::$twoFactorAuthenticationMaxAttempts wrong codes, no code is checked for that user
 * until Module::$twoFactorAuthenticationLockoutTime seconds have passed since the last one
 * that was checked. An attempt refused while locked changes nothing, so it does not extend the lock.
 *
 * The count is kept on the user record, not in the session: whoever is guessing controls
 * their own session and could reset a count kept there by dropping the cookie.
 *
 * Every attempt is counted before the code is checked (and the count reset when it is
 * right), in one conditional UPDATE: concurrent requests cannot all pass on the same stale count,
 * nor clear each other's count once the window has expired.
 */
class TwoFactorAttemptLimiter
{
    /**
     * @var User
     */
    protected $user;
    /**
     * @var int
     */
    protected $maxAttempts;
    /**
     * @var int
     */
    protected $lockoutTime;
    /**
     * @var string column of the user record with the count
     */
    protected $attemptsColumn = 'auth_tf_failed_attempts';
    /**
     * @var string column of the user record with the time of the last wrong attempt
     */
    protected $lastFailedAtColumn = 'auth_tf_last_failed_at';

    /**
     * @param User $user
     */
    public function __construct(User $user)
    {
        $this->user = $user;
        /** @var Module $module */
        $module = Yii::$app->getModule('user');
        $this->maxAttempts = (int) $module->twoFactorAuthenticationMaxAttempts;
        $this->lockoutTime = (int) $module->twoFactorAuthenticationLockoutTime;
    }

    /**
     * Counts an attempt at a code for the user.
     *
     * @return bool whether the code may be checked; false when the user is locked out
     */
    public function beginAttempt()
    {
        if ($this->maxAttempts <= 0 || $this->lockoutTime <= 0) {
            return true;
        }
        $now = time();
        $expiredAt = $now - $this->lockoutTime;
        // The count comes first: MySQL and MariaDB assign from left to right, and it needs the old time.
        // An accepted attempt always changes the row, so no affected row means that the user is locked out.
        $counted = $this->user::updateAll(
            [
                $this->attemptsColumn => new Expression(
                    "CASE WHEN [[{$this->lastFailedAtColumn}]] IS NULL OR [[{$this->lastFailedAtColumn}]] <= :expiredAt"
                    . " THEN 1 ELSE [[{$this->attemptsColumn}]] + 1 END",
                    [':expiredAt' => $expiredAt]
                ),
                $this->lastFailedAtColumn => $now,
            ],
            [
                'and',
                ['id' => $this->user->id],
                [
                    'or',
                    ['<', $this->attemptsColumn, $this->maxAttempts],
                    [$this->lastFailedAtColumn => null],
                    ['<=', $this->lastFailedAtColumn, $expiredAt],
                ],
            ]
        );

        return $counted > 0;
    }

    /**
     * Clears the count: called once a code has been accepted.
     */
    public function reset()
    {
        // Not updateAttributes(), which writes nothing when the model, loaded before the attempt, already holds these values
        $values = [$this->attemptsColumn => 0, $this->lastFailedAtColumn => null];
        $this->user::updateAll($values, ['id' => $this->user->id]);
        foreach ($values as $column => $value) {
            $this->user->setAttribute($column, $value);
            $this->user->setOldAttribute($column, $value);
        }
    }

    /**
     * @return int seconds left before the user may try a code again (0 if not locked out)
     */
    public function getRemainingLockoutTime()
    {
        $state = $this->readState();
        if ($this->maxAttempts <= 0 || $state['attempts'] < $this->maxAttempts || $state['lastFailedAt'] === null) {
            return 0;
        }

        return max(0, $state['lastFailedAt'] + $this->lockoutTime - time());
    }

    /**
     * Reads the count from the database, not from the model, which may be stale when
     * other requests for the same user run at the same time.
     *
     * @return array{attempts: int, lastFailedAt: int|null}
     */
    protected function readState()
    {
        $row = (new \yii\db\Query())
            ->select([$this->attemptsColumn, $this->lastFailedAtColumn])
            ->from($this->user::tableName())
            ->where(['id' => $this->user->id])
            ->one($this->user::getDb());

        return [
            'attempts' => (int) ($row[$this->attemptsColumn] ?? 0),
            'lastFailedAt' => isset($row[$this->lastFailedAtColumn]) ? (int) $row[$this->lastFailedAtColumn] : null,
        ];
    }
}
