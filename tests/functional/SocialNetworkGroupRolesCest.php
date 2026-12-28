<?php

use Da\User\Event\SocialNetworkAuthEvent;
use Da\User\Model\SocialNetworkAccount;
use Da\User\Model\User;
use Da\User\Service\SocialNetworkAuthenticateService;
use tests\_fixtures\AssignmentFixture;
use tests\_fixtures\PermissionFixture;
use tests\_fixtures\ProfileFixture;
use tests\_fixtures\UserFixture;
use yii\authclient\AuthAction;

/**
 * Social network login with the module options socialNetworkLinkByEmail, socialNetworkGroupRoles and
 * socialNetworkCreateByGroup, through SocialNetworkAuthenticateService (no round trip to a provider).
 *
 * Fixtures: user #1 (user@example.com) has the role "admin"; user #4 (steven@example.com) is blocked.
 */
class SocialNetworkGroupRolesCest
{
    const GROUP_ADMINS = 'group-admins';
    const GROUP_EDITORS = 'group-editors';

    public function _before(FunctionalTester $I)
    {
        $I->haveFixtures([
            'user' => UserFixture::class,
            'profile' => ProfileFixture::class,
            'permission' => PermissionFixture::class,
            'assignment' => AssignmentFixture::class,
        ]);
        $auth = Yii::$app->authManager;
        foreach (['editor', 'viewer'] as $name) {
            if ($auth->getRole($name) === null) {
                $auth->add($auth->createRole($name));
            }
        }
        Yii::$app->user->logout();
    }

    public function withoutTheNewOptionsAnUnknownAccountIsRefusedAsBefore(FunctionalTester $I)
    {
        $this->configure(['enableSocialNetworkRegistration' => false]);
        $client = $this->client('user@example.com', [self::GROUP_ADMINS]);

        $I->assertFalse($this->login($client));
        $I->assertTrue(Yii::$app->user->isGuest);
        $I->assertNull(SocialNetworkAccount::find()->where(['client_id' => $client->accountId])->one());
    }

    public function anUnknownPersonInAMappedGroupIsCreatedWithItsRoles(FunctionalTester $I)
    {
        $this->configure($this->groupOptions());
        $created = [];
        $client = $this->client('new.admin@example.com', [self::GROUP_ADMINS, 'unmapped-group']);

        $controller = $this->controller();
        $controller->on(SocialNetworkAuthEvent::EVENT_AFTER_CREATE_USER, function (SocialNetworkAuthEvent $event) use (&$created) {
            $created[] = $event->getAccount()->user->email;
        });
        $I->assertTrue($this->login($client, $controller));

        $user = User::find()->where(['email' => 'new.admin@example.com'])->one();
        $I->assertNotNull($user);
        $I->assertSame('new.admin@example.com', $user->username);
        $I->assertNotNull($user->confirmed_at);
        $I->assertSame(['new.admin@example.com'], $created);
        $I->assertSame(['admin', 'editor'], $this->roles($user->id));
        $I->assertSame((int)$user->id, (int)SocialNetworkAccount::find()->where(['client_id' => $client->accountId])->one()->user_id);
        $I->assertSame((int)$user->id, (int)Yii::$app->user->id);
    }

    public function anUnknownPersonWithoutMappedGroupsIsNotCreated(FunctionalTester $I)
    {
        $this->configure($this->groupOptions());
        $client = $this->client('nobody@example.com', ['unmapped-group']);

        $I->assertFalse($this->login($client));
        $I->assertNull(User::find()->where(['email' => 'nobody@example.com'])->one());
        $I->assertNull(SocialNetworkAccount::find()->where(['client_id' => $client->accountId])->one());
    }

    public function creationByGroupDoesNotLinkAnExistingEmailWithoutLinkByEmail(FunctionalTester $I)
    {
        $this->configure(array_merge($this->groupOptions(), ['socialNetworkLinkByEmail' => false]));
        $client = $this->client('user@example.com', [self::GROUP_EDITORS]);

        $I->assertFalse($this->login($client));
        $I->assertTrue(Yii::$app->user->isGuest);
        $I->assertNull(SocialNetworkAccount::find()->where(['client_id' => $client->accountId])->one());
        $I->assertSame(['admin'], $this->roles(1));
    }

    public function linkByEmailIsOffByDefault(FunctionalTester $I)
    {
        $this->configure(['enableSocialNetworkRegistration' => false]);

        $I->assertFalse($this->login($this->client('user@example.com', [])));
        $I->assertTrue(Yii::$app->user->isGuest);
    }

    public function anExistingUserLosesTheMappedRolesOfGroupsItLeftAndKeepsTheOthers(FunctionalTester $I)
    {
        $this->configure($this->groupOptions());
        Yii::$app->authManager->assign(Yii::$app->authManager->getRole('viewer'), 1);
        $before = $after = null;
        $controller = $this->controller();
        $controller->on(SocialNetworkAuthEvent::EVENT_AFTER_ROLE_SYNC, function (SocialNetworkAuthEvent $event) use (&$before, &$after) {
            $before = $event->rolesBefore;
            $after = $event->rolesAfter;
        });

        $I->assertTrue($this->login($this->client('user@example.com', [self::GROUP_EDITORS]), $controller));

        $I->assertSame(1, (int)Yii::$app->user->id);
        $I->assertSame(['editor', 'viewer'], $this->roles(1));
        $I->assertSame(['admin', 'viewer'], $before);
        $I->assertSame(['editor', 'viewer'], $after);
        $I->assertSame(1, (int)SocialNetworkAccount::find()->where(['provider' => 'fake'])->one()->user_id);
    }

    public function groupsThatCannotBeReadRefuseTheLoginAndWriteNothing(FunctionalTester $I)
    {
        $this->configure($this->groupOptions());
        $client = $this->client('user@example.com', null);

        $I->assertFalse($this->login($client));
        $I->assertTrue(Yii::$app->user->isGuest);
        $I->assertSame(['admin'], $this->roles(1));
        $I->assertNull(SocialNetworkAccount::find()->where(['client_id' => $client->accountId])->one());
    }

    public function aHandlerOfBeforeAuthenticateCanRefuseAndEverythingIsRolledBack(FunctionalTester $I)
    {
        $this->configure($this->groupOptions());
        $controller = $this->controller();
        $controller->on(SocialNetworkAuthEvent::EVENT_BEFORE_AUTHENTICATE, function (SocialNetworkAuthEvent $event) {
            $event->isValid = false;
        });
        $client = $this->client('new.admin@example.com', [self::GROUP_ADMINS]);

        $I->assertFalse($this->login($client, $controller));
        $I->assertTrue(Yii::$app->user->isGuest);
        $I->assertNull(User::find()->where(['email' => 'new.admin@example.com'])->one());
        $I->assertNull(SocialNetworkAccount::find()->where(['client_id' => $client->accountId])->one());
    }

    public function aHandlerOfAfterRoleSyncCanRefuseAndTheRolesAreRolledBack(FunctionalTester $I)
    {
        $this->configure($this->groupOptions());
        $controller = $this->controller();
        $controller->on(SocialNetworkAuthEvent::EVENT_AFTER_ROLE_SYNC, function (SocialNetworkAuthEvent $event) {
            $event->isValid = $event->rolesAfter !== [];
        });

        $I->assertFalse($this->login($this->client('user@example.com', []), $controller));
        $I->assertTrue(Yii::$app->user->isGuest);
        $I->assertSame(['admin'], $this->roles(1));
    }

    public function aBlockedUserIsRefusedAndItsRolesAreNotTouched(FunctionalTester $I)
    {
        $this->configure($this->groupOptions());

        $I->assertFalse($this->login($this->client('steven@example.com', [self::GROUP_ADMINS])));
        $I->assertTrue(Yii::$app->user->isGuest);
        $I->assertSame([], $this->roles(4));
    }

    private function groupOptions()
    {
        return [
            'enableSocialNetworkRegistration' => false,
            'socialNetworkLinkByEmail' => true,
            'socialNetworkCreateByGroup' => true,
            'socialNetworkGroupRoles' => [
                'fake' => [
                    self::GROUP_ADMINS => ['admin', 'editor'],
                    self::GROUP_EDITORS => ['editor'],
                ],
            ],
        ];
    }

    private function configure(array $options)
    {
        Yii::configure(Yii::$app->getModule('user'), $options);
    }

    /**
     * @param string[]|null $groups
     */
    private function client($email, $groups)
    {
        return new FakeGroupsClient(['id' => 'fake', 'accountId' => 'fake-' . md5($email), 'accountEmail' => $email, 'groups' => $groups]);
    }

    private function controller()
    {
        return Yii::$app->getModule('user')->createControllerByID('security');
    }

    private function login(FakeGroupsClient $client, $controller = null)
    {
        $controller = $controller ?: $this->controller();
        $action = new AuthAction('auth', $controller);
        $controller->action = $action;
        $service = $controller->make(SocialNetworkAuthenticateService::class, [$controller, $action, $client]);

        return $service->run();
    }

    /**
     * @return string[] sorted role names of a user
     */
    private function roles($userId)
    {
        $roles = array_keys(Yii::$app->authManager->getRolesByUser($userId));
        sort($roles);

        return $roles;
    }
}
