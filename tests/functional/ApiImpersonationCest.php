<?php

use Da\User\Controller\api\v1\SecurityController;
use Da\User\Event\UserEvent;
use Da\User\Model\ImpersonationLog;
use Da\User\Model\User;
use tests\_fixtures\AssignmentFixture;
use tests\_fixtures\PermissionFixture;
use tests\_fixtures\UserFixture;
use yii\base\Event;
use yii\filters\auth\CompositeAuth;
use yii\helpers\Url;
use yii\web\ForbiddenHttpException;

/**
 * The REST impersonation: who gets a token to act as whom, and what is left on record.
 */
class ApiImpersonationCest
{
    /** `administrators` of the test application. */
    const ADMIN = 'user';

    public function _before(FunctionalTester $I)
    {
        $I->haveFixtures(['user' => UserFixture::class]);
        ImpersonationLog::deleteAll();
    }

    public function _after(FunctionalTester $I)
    {
        Event::offAll();
        $module = Yii::$app->getModule('user');
        $module->enableSwitchIdentities = true;
        $module->disableIpLogging = false;
        $module->administratorPermissionName = null;
    }

    public function testAdministratorGetsTheUsersTokenAndItIsRecorded(FunctionalTester $I)
    {
        Yii::$app->getModule('user')->disableIpLogging = true;
        $admin = $this->signIn($I, self::ADMIN);
        $user = $I->grabFixture('user', 'seconduser');

        $answer = $this->impersonate($I, $user->id);

        $I->seeResponseCodeIs(200);
        $I->dontSeeCookie('userToken');
        $logs = ImpersonationLog::find()->all();
        $I->assertCount(1, $logs);
        $I->assertSame(['token' => 'token-' . $user->id . '-' . $logs[0]->id], $answer);
        $I->assertEquals([$admin->id, $user->id], [$logs[0]->impersonator_id, $logs[0]->user_id]);
        $I->assertSame('127.0.0.1', $logs[0]->ip);
        $I->assertNotNull($logs[0]->created_at);
        $I->assertNull($logs[0]->ended_at);
    }

    public function testNobodyElseCanImpersonate(FunctionalTester $I)
    {
        $target = $I->grabFixture('user', 'user_with_expired_recovery_token');

        $I->amGoingTo('ask without being signed in');
        $this->impersonate($I, $target->id);
        $I->seeResponseCodeIs(401);

        $I->amGoingTo('ask as an ordinary user, for an existing id and for a missing one');
        $this->signIn($I, 'seconduser');
        foreach ([$target->id, 999999] as $id) {
            $this->impersonate($I, $id);
            $I->seeResponseCodeIs(403);
        }

        $this->seeNothingRecorded($I);
    }

    public function testRefusedTargets(FunctionalTester $I)
    {
        $admin = $this->signIn($I, self::ADMIN);

        foreach ([
            [$admin->id, 400],
            [$I->grabFixture('user', 'blocked')->id, 403],
            [999999, 404],
            ['', 400],
            ['1 OR 1=1', 400],
            [['4'], 400],
        ] as list($id, $status)) {
            $this->impersonate($I, $id);
            $I->seeResponseCodeIs($status);
        }

        $this->seeNothingRecorded($I);
    }

    public function testAdministratorsByPermissionCanImpersonateUsersButNotEachOther(FunctionalTester $I)
    {
        $I->haveFixtures(['permission' => PermissionFixture::class, 'assignment' => AssignmentFixture::class]);
        $module = Yii::$app->getModule('user');
        $module->administratorPermissionName = 'admin';
        $auth = Yii::$app->getAuthManager();
        $caller = $I->grabFixture('user', 'seconduser');
        $other = $I->grabFixture('user', 'user_with_expired_recovery_token');
        $auth->assign($auth->getRole('admin'), $caller->id);
        $this->signIn($I, 'seconduser');

        $this->impersonate($I, $other->id);
        $I->seeResponseCodeIs(200);

        $auth->assign($auth->getRole('admin'), $other->id);
        $this->impersonate($I, $other->id);
        $I->seeResponseCodeIs(403);

        $I->assertEquals(1, ImpersonationLog::find()->count());
    }

    public function testABlockedAdministratorCannotImpersonate(FunctionalTester $I)
    {
        $admin = $this->signIn($I, self::ADMIN);
        $admin->updateAttributes(['blocked_at' => time()]);

        $this->impersonate($I, $I->grabFixture('user', 'seconduser')->id);

        $I->seeResponseCodeIs(403);
        $this->seeNothingRecorded($I);
    }

    public function testTheWebSessionIsNotEnough(FunctionalTester $I)
    {
        $I->amLoggedInAs(User::findOne($I->grabFixture('user', self::ADMIN)->id));
        $target = $I->grabFixture('user', 'seconduser')->id;

        $this->impersonate($I, $target);
        $I->seeResponseCodeIs(401);

        $I->amGoingTo('ask again where the application configures no authentication method');
        $definition = Yii::$container->getDefinitions()[CompositeAuth::class];
        Yii::$container->set(CompositeAuth::class, ['authMethods' => []]);
        $this->impersonate($I, $target);
        Yii::$container->set(CompositeAuth::class, $definition);
        $I->seeResponseCodeIs(401);

        $this->seeNothingRecorded($I);
    }

    public function testDisabledWithSwitchIdentities(FunctionalTester $I)
    {
        $this->signIn($I, self::ADMIN);
        Yii::$app->getModule('user')->enableSwitchIdentities = false;

        $this->impersonate($I, $I->grabFixture('user', 'seconduser')->id);

        $I->seeResponseCodeIs(403);
        $this->seeNothingRecorded($I);
    }

    public function testAHandlerCanRefuse(FunctionalTester $I)
    {
        $this->signIn($I, self::ADMIN);
        $user = $I->grabFixture('user', 'seconduser');
        $asked = null;
        Event::on(
            SecurityController::class,
            UserEvent::EVENT_BEFORE_SWITCH_IDENTITY,
            function (UserEvent $event) use (&$asked) {
                $asked = $event->getUser()->id;
                throw new ForbiddenHttpException('Not this one');
            }
        );

        $this->impersonate($I, $user->id);

        $I->seeResponseCodeIs(403);
        $I->assertEquals($user->id, $asked);
        $this->seeNothingRecorded($I);
    }

    public function testEndClosesOnlyTheCallersOpenImpersonations(FunctionalTester $I)
    {
        $admin = $this->signIn($I, self::ADMIN);
        $user = $I->grabFixture('user', 'seconduser');
        $this->impersonate($I, $user->id);
        $others = new ImpersonationLog(['impersonator_id' => 77, 'user_id' => $user->id]);
        $others->save();

        $I->assertSame(['ended' => 1], $this->post($I, 'end-impersonation'));
        $I->assertSame(['ended' => 0], $this->post($I, 'end-impersonation'));

        $I->assertNotNull(ImpersonationLog::findOne(['impersonator_id' => $admin->id])->ended_at);
        $others->refresh();
        $I->assertNull($others->ended_at);
    }

    public function testTheTokenStopsWorkingWhenTheAdministratorLeaves(FunctionalTester $I)
    {
        $admin = $this->signIn($I, self::ADMIN);
        $user = User::findOne($I->grabFixture('user', 'seconduser')->id);
        $token = $this->impersonate($I, $user->id)['token'];
        $I->assertEquals($user->id, $this->whoIs($token));

        $I->amGoingTo('block the administrator, then let them in again');
        $admin->updateAttributes(['blocked_at' => time()]);
        $I->assertNull($this->whoIs($token));
        $admin->updateAttributes(['blocked_at' => null]);
        $I->assertEquals($user->id, $this->whoIs($token));

        $I->amGoingTo('use the record for somebody else');
        $logId = ImpersonationLog::find()->one()->id;
        $I->assertNull($this->whoIs('token-' . $admin->id . '-' . $logId));

        $this->post($I, 'end-impersonation');
        $I->assertNull($this->whoIs($token));
        $I->assertEquals($user->id, $this->whoIs('token-' . $user->id), 'The own login of the user is untouched');
    }

    public function testTheTokenStopsWorkingWhenTheCallerIsNoLongerAnAdministrator(FunctionalTester $I)
    {
        $I->haveFixtures(['permission' => PermissionFixture::class, 'assignment' => AssignmentFixture::class]);
        Yii::$app->getModule('user')->administratorPermissionName = 'admin';
        $auth = Yii::$app->getAuthManager();
        $caller = $this->signIn($I, 'seconduser');
        $auth->assign($auth->getRole('admin'), $caller->id);
        $target = $I->grabFixture('user', 'user_with_expired_recovery_token');
        $token = $this->impersonate($I, $target->id)['token'];
        $I->assertEquals($target->id, $this->whoIs($token));

        $auth->revoke($auth->getRole('admin'), $caller->id);

        $I->assertNull($this->whoIs($token));
    }

    public function testOnlyPost(FunctionalTester $I)
    {
        $this->signIn($I, self::ADMIN);
        $I->amOnRoute('/user/api/v1/security/impersonate', [
            'user_id' => $I->grabFixture('user', 'seconduser')->id,
        ]);
        $I->seeResponseCodeIs(405);
        $this->seeNothingRecorded($I);
    }

    /** @return User */
    private function signIn(FunctionalTester $I, $fixture)
    {
        $user = User::findOne($I->grabFixture('user', $fixture)->id);
        $I->haveHttpHeader('Authorization', 'Bearer token-' . $user->id);

        return $user;
    }

    /** @return int|null the user a token authenticates, as `HttpBearerAuth` resolves it */
    private function whoIs($token)
    {
        $class = Yii::$app->getUser()->identityClass;
        $identity = $class::findIdentityByAccessToken($token);

        return $identity === null ? null : $identity->id;
    }

    private function impersonate(FunctionalTester $I, $userId)
    {
        return $this->post($I, 'impersonate', ['user_id' => $userId]);
    }

    private function post(FunctionalTester $I, $action, array $body = [])
    {
        $I->haveHttpHeader('Accept', 'application/json');
        $I->sendAjaxPostRequest(Url::to(['/user/api/v1/security/' . $action]), $body);

        return json_decode($I->grabPageSource(), true);
    }

    private function seeNothingRecorded(FunctionalTester $I)
    {
        $I->assertEquals(0, ImpersonationLog::find()->count());
    }
}
