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

use Da\User\Contracts\AuthClientGroupsInterface;
use Da\User\Contracts\AuthClientInterface;
use Da\User\Contracts\ServiceInterface;
use Da\User\Controller\SecurityController;
use Da\User\Event\SocialNetworkAuthEvent;
use Da\User\Model\SocialNetworkAccount;
use Da\User\Model\User;
use Da\User\Query\SocialNetworkAccountQuery;
use Da\User\Query\UserQuery;
use Da\User\Traits\ModuleAwareTrait;
use Yii;
use yii\authclient\AuthAction;
use yii\base\InvalidConfigException;
use yii\helpers\Url;

/**
 * Logs a user in after a successful social network authentication.
 *
 * 1. The account is looked up by provider and client id. When it is not linked to a user yet, the user with the
 *    same e-mail is used if registration is enabled or `socialNetworkLinkByEmail` is set; otherwise, when
 *    `socialNetworkCreateByGroup` is set and the client's groups map to at least one role, the user is created.
 *    Without a user and with registration disabled the login is refused.
 * 2. `beforeAuthenticate` is triggered; a handler can refuse the login (`$event->isValid = false`).
 * 3. For a client listed in `socialNetworkGroupRoles`, the roles of its map are aligned with the user's groups
 *    (`afterRoleSync`, which can refuse the login too). A client whose groups cannot be read is refused.
 * 4. Steps 1-3 run in one transaction, rolled back when the login is refused; then a blocked user is refused, an
 *    account without user goes to the "connect" page, and any other user is logged in.
 */
class SocialNetworkAuthenticateService implements ServiceInterface
{
    use ModuleAwareTrait;

    protected $controller;
    protected $authAction;
    protected $client;
    protected $socialNetworkAccountQuery;
    protected $userQuery;

    public function __construct(
        SecurityController $controller,
        AuthAction $authAction,
        AuthClientInterface $client,
        SocialNetworkAccountQuery $socialNetworkAccountQuery,
        UserQuery $userQuery
    ) {
        $this->controller = $controller;
        $this->authAction = $authAction;
        $this->client = $client;
        $this->socialNetworkAccountQuery = $socialNetworkAccountQuery;
        $this->userQuery = $userQuery;
    }

    public function run()
    {
        $module = $this->controller->module;
        $groupRoles = $this->getGroupRoles();
        $wantedRoles = [];
        if ($groupRoles !== null) {
            $groups = $this->client->getGroups();
            if ($groups === null) {
                Yii::warning('Social network login refused: the groups of ' . $this->client->getId() . ' account ' . $this->client->getUserId() . ' cannot be read', __CLASS__);
                return $this->refuse(Yii::t('usuario', 'Unable to read your groups. Please try again or contact the administrator.'));
            }
            $wantedRoles = $this->rolesOfGroups($groupRoles, $groups);
        }

        $account = $this->socialNetworkAccountQuery->whereClient($this->client)->one();
        $user = $account !== null ? $account->user : null;
        $email = $this->client->getEmail();
        $userOfEmail = $user === null && $email !== null ? $this->userQuery->whereEmail($email)->one() : null;
        if ($user === null && ($module->enableSocialNetworkRegistration || $module->socialNetworkLinkByEmail)) {
            $user = $userOfEmail;
        }
        // never a second user with the e-mail of an existing one, which is linked only as configured above
        $create = $user === null && $userOfEmail === null && $email !== null
            && $module->socialNetworkCreateByGroup && $wantedRoles !== [];
        if (!$module->enableSocialNetworkRegistration && $user === null && !$create) {
            return $this->refuse(Yii::t('usuario', 'Registration on this website is disabled'));
        }

        $transaction = SocialNetworkAccount::getDb()->beginTransaction();
        try {
            if ($account === null) {
                $account = $this->createAccount();
                if (!$account) {
                    $transaction->rollBack();
                    return $this->refuse(Yii::t('usuario', 'Unable to create an account.'));
                }
            } elseif ($account->user === null && $user !== null && $module->socialNetworkLinkByEmail) {
                $account->user_id = $user->id;
                $account->save(false);
                $account->populateRelation('user', $user);
            }

            if ($create && $account->user === null) {
                $created = $this->createUser($account);
                if ($created === null) {
                    $transaction->rollBack();
                    return $this->refuse(Yii::t('usuario', 'Unable to create an account.'));
                }
                $createEvent = $this->makeEvent($account);
                $this->controller->trigger(SocialNetworkAuthEvent::EVENT_AFTER_CREATE_USER, $createEvent);
                if (!$createEvent->isValid) {
                    $transaction->rollBack();
                    return $this->refuse(null);
                }
            }

            $event = $this->makeEvent($account);
            $this->controller->trigger(SocialNetworkAuthEvent::EVENT_BEFORE_AUTHENTICATE, $event);
            if (!$event->isValid) {
                $transaction->rollBack();
                return $this->refuse(null);
            }

            if ($groupRoles !== null && $account->user instanceof User && !$account->user->getIsBlocked()) {
                $syncEvent = $this->syncRoles($account, $this->managedRoles($groupRoles), $wantedRoles);
                if (!$syncEvent->isValid) {
                    $transaction->rollBack();
                    return $this->refuse(null);
                }
            }
            $transaction->commit();
        } catch (\Throwable $e) {
            $transaction->rollBack();
            throw $e;
        }

        $result = false;
        if ($account->user instanceof User) {
            if ($account->user->getIsBlocked()) {
                Yii::$app->session->setFlash('danger', Yii::t('usuario', 'Your account has been blocked.'));
                $this->authAction->setSuccessUrl(Url::to(['/' . $this->getModule()->id . '/security/login']));
            } else {
                $result = Yii::$app->user->login($account->user, $module->rememberLoginLifespan);
                if ($result) {
                    $account->user->updateAttributes([
                        'last_login_at' => time(),
                        'last_login_ip' => $module->disableIpLogging ? '127.0.0.1' : Yii::$app->request->getUserIP(),
                    ]);
                    $this->authAction->setSuccessUrl(Yii::$app->getUser()->getReturnUrl());
                }
            }
        } else {
            $this->authAction->setSuccessUrl($account->getConnectionUrl());
            $result = true;
        }

        $this->controller->trigger(SocialNetworkAuthEvent::EVENT_AFTER_AUTHENTICATE, $event);
        return $result;
    }

    protected function createAccount()
    {
        $data = $this->client->getUserAttributes();

        /** @var SocialNetworkAccount $account */
        $account = $this->controller->make(
            SocialNetworkAccount::class,
            [],
            [
                'provider' => $this->client->getId(),
                'client_id' => $this->client->getUserId(),
                'data' => json_encode($data),
                'username' => $this->client->getUserName(),
                'email' => $this->client->getEmail(),
            ]
        );

        if (($user = $this->getUser($account)) instanceof User) {
            $account->user_id = $user->id;
        }

        if (!$account->save(false)) {
            return null;
        }

        return $account;
    }

    protected function getUser(SocialNetworkAccount $account)
    {
        if ($account->email === null) {
            return null;
        }
        return $this->userQuery->whereEmail($account->email)->one();
    }

    /**
     * Creates the user of an account from its groups (`socialNetworkCreateByGroup`): the e-mail is both username
     * and e-mail, the password is random, the user is confirmed and no mail is sent.
     *
     * @return User|null null when the user does not validate (e.g. the e-mail is not a valid username)
     */
    protected function createUser(SocialNetworkAccount $account)
    {
        $email = $this->client->getEmail();
        /** @var User $user */
        $user = $this->controller->make(User::class, [], ['scenario' => 'create', 'username' => $email, 'email' => $email]);
        /** @var UserCreateService $service */
        $service = $this->controller->make(UserCreateService::class, [$user, null]);
        if (!$service->run()) {
            Yii::warning('Social network user not created for ' . $email . ': ' . json_encode($user->getErrors()), __CLASS__);
            return null;
        }
        $account->user_id = $user->id;
        $account->save(false);
        $account->populateRelation('user', $user);
        Yii::info('User #' . $user->id . ' created from the groups of ' . $this->client->getId() . ' account ' . $this->client->getUserId(), __CLASS__);

        return $user;
    }

    /**
     * Grants the managed roles the groups map to, revokes the other managed roles, leaves every other role alone,
     * then triggers `afterRoleSync`.
     *
     * @param  string[]               $managed
     * @param  string[]               $wanted
     * @throws InvalidConfigException when there is no authManager or a mapped role does not exist
     */
    protected function syncRoles(SocialNetworkAccount $account, array $managed, array $wanted)
    {
        $auth = Yii::$app->getAuthManager();
        if ($auth === null) {
            throw new InvalidConfigException('socialNetworkGroupRoles needs an authManager component.');
        }
        $userId = $account->user->id;
        $before = array_keys($auth->getRolesByUser($userId));
        sort($before);
        foreach ($managed as $name) {
            $has = in_array($name, $before, true);
            $wants = in_array($name, $wanted, true);
            if ($has === $wants) {
                continue;
            }
            $role = $auth->getRole($name);
            if ($role === null) {
                throw new InvalidConfigException("Role \"{$name}\" of socialNetworkGroupRoles does not exist.");
            }
            if ($wants) {
                $auth->assign($role, $userId);
            } else {
                $auth->revoke($role, $userId);
            }
        }
        $after = array_values(array_unique(array_merge(array_diff($before, $managed), $wanted)));
        sort($after);
        if ($before !== $after) {
            Yii::info('Roles of user #' . $userId . ' aligned with its groups: ' . implode(', ', $before) . ' -> ' . implode(', ', $after), __CLASS__);
        }

        $event = $this->makeEvent($account);
        $event->rolesBefore = $before;
        $event->rolesAfter = $after;
        $this->controller->trigger(SocialNetworkAuthEvent::EVENT_AFTER_ROLE_SYNC, $event);

        return $event;
    }

    /**
     * The group → roles map of this client, or null when its roles do not come from groups.
     *
     * @throws InvalidConfigException when the client is mapped but cannot tell the groups
     * @return array|null
     */
    protected function getGroupRoles()
    {
        $map = $this->controller->module->socialNetworkGroupRoles[$this->client->getId()] ?? null;
        if (empty($map)) {
            return null;
        }
        if (!$this->client instanceof AuthClientGroupsInterface) {
            throw new InvalidConfigException('The auth client "' . $this->client->getId() . '" of socialNetworkGroupRoles must implement ' . AuthClientGroupsInterface::class . '.');
        }

        return $map;
    }

    /**
     * @param  string[] $groups
     * @return string[] the roles the groups map to
     */
    protected function rolesOfGroups(array $groupRoles, array $groups)
    {
        $roles = [];
        foreach ($groups as $group) {
            if (isset($groupRoles[$group])) {
                $roles = array_merge($roles, (array)$groupRoles[$group]);
            }
        }

        return array_values(array_unique($roles));
    }

    /**
     * @return string[] every role named in the map
     */
    protected function managedRoles(array $groupRoles)
    {
        $roles = [];
        foreach ($groupRoles as $groupRolesOfOne) {
            $roles = array_merge($roles, (array)$groupRolesOfOne);
        }

        return array_values(array_unique($roles));
    }

    /**
     * @return SocialNetworkAuthEvent
     */
    protected function makeEvent(SocialNetworkAccount $account)
    {
        return Yii::createObject(SocialNetworkAuthEvent::class, [$account, $this->client]);
    }

    /**
     * Ends a refused login on the login page, with a flash message when one is given (handlers that refuse set
     * their own).
     *
     * @param  string|null $message
     * @return bool        false
     */
    protected function refuse($message)
    {
        if ($message !== null) {
            Yii::$app->session->setFlash('danger', $message);
        }
        $this->authAction->setSuccessUrl(Url::to(['/' . $this->getModule()->id . '/security/login']));

        return false;
    }
}
