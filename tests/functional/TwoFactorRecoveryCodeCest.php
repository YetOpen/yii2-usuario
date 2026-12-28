<?php

use Da\TwoFA\Manager;
use Da\User\Model\AuthTfRecoveryCode;
use Da\User\Model\User;
use Da\User\Service\RecoveryCodeGeneratorService;
use tests\_fixtures\UserFixture;
use yii\helpers\Url;

/**
 * Recovery codes, the way out when the second factor is lost: on the web code step and on
 * the REST API (which also covers the API login's 2FA challenge up to the code check). A
 * valid recovery code turns 2FA off and signs nobody in; it cannot be used twice.
 */
class TwoFactorRecoveryCodeCest
{
    public function _before(FunctionalTester $I)
    {
        $I->haveFixtures(['user' => UserFixture::class]);
        Yii::$app->getModule('user')->enableTwoFactorAuthentication = true;
    }

    public function _after(FunctionalTester $I)
    {
        Yii::$app->getModule('user')->enableTwoFactorAuthentication = false;
    }

    public function testRecoveryCodeDisablesTwoFactorOnTheWeb(FunctionalTester $I)
    {
        list($user, $codes) = $this->userWithRecoveryCodes($I);

        $this->submitCredentials($I, $user->email);
        $I->amOnRoute('/user/security/recovery-code');
        $I->submitForm('#recovery-code-form', ['recoveryCode' => $codes[3]]);

        $I->seeInCurrentUrl('login');
        $I->see('Two factor authentication has been disabled. Please log in again.');
        $I->assertTrue(Yii::$app->user->getIsGuest(), 'A recovery code must not sign the user in');
        $this->seeTwoFactorDisabled($I, $user);
        $I->expectTo('be told by e-mail that 2FA was turned off');
        $I->assertSame($user->email, $I->grabLastSentEmail()->getSymfonyEmail()->getTo()[0]->getAddress());

        $I->amGoingTo('sign in again with the password alone');
        $this->submitCredentials($I, $user->email);
        $I->assertEquals($user->id, Yii::$app->user->id);
    }

    public function testWrongRecoveryCodeIsRefusedOnTheWeb(FunctionalTester $I)
    {
        list($user) = $this->userWithRecoveryCodes($I);

        $this->submitCredentials($I, $user->email);
        $I->amOnRoute('/user/security/recovery-code');
        $I->submitForm('#recovery-code-form', ['recoveryCode' => 'not-a-code']);

        $I->see('Invalid or already used recovery code.');
        $I->seeRecord(User::class, ['id' => $user->id, 'auth_tf_enabled' => 1]);
        $I->assertSame(10, (int) AuthTfRecoveryCode::find()->where(['user_id' => $user->id])->count());
    }

    public function testEmptyRecoveryCodeIsRefusedOnTheWeb(FunctionalTester $I)
    {
        list($user) = $this->userWithRecoveryCodes($I);

        $this->submitCredentials($I, $user->email);
        $I->amOnRoute('/user/security/recovery-code');
        $I->submitForm('#recovery-code-form', ['recoveryCode' => '  ']);

        $I->see('Please enter a recovery code.');
        $I->seeRecord(User::class, ['id' => $user->id, 'auth_tf_enabled' => 1]);
    }

    public function testRecoveryCodePageNeedsThePasswordFirst(FunctionalTester $I)
    {
        list($user, $codes) = $this->userWithRecoveryCodes($I);

        $I->amOnRoute('/user/security/recovery-code');
        $I->seeInCurrentUrl('login');
        $I->sendAjaxPostRequest(Url::to(['/user/security/recovery-code']), ['recoveryCode' => $codes[0]]);

        $I->seeRecord(User::class, ['id' => $user->id, 'auth_tf_enabled' => 1]);
    }

    public function testApiLoginAsksForTheSecondFactor(FunctionalTester $I)
    {
        list($user) = $this->userWithRecoveryCodes($I);

        $I->sendAjaxPostRequest(Url::to(['/user/api/v1/security/login']), ['login' => $user->email, 'password' => 'qwerty']);

        $I->seeResponseCodeIs(200);
        $response = json_decode($I->grabPageSource(), true);
        $I->assertTrue($response['tfa_required']);
        $I->assertNotEmpty($response['tfa_token']);
        $I->assertArrayNotHasKey('token', $response, 'No access token before the second factor');
    }

    public function testApiLoginWithAWrongPasswordGetsNoChallenge(FunctionalTester $I)
    {
        list($user) = $this->userWithRecoveryCodes($I);

        $I->sendAjaxPostRequest(Url::to(['/user/api/v1/security/login']), ['login' => $user->email, 'password' => 'wrong']);

        $I->seeResponseCodeIs(401);
        $I->assertStringNotContainsString('tfa_token', $I->grabPageSource());
    }

    public function testApiVerifyRefusesAWrongCode(FunctionalTester $I)
    {
        list($user) = $this->userWithRecoveryCodes($I);
        $token = $this->apiChallenge($I, $user);

        $I->sendAjaxPostRequest(Url::to(['/user/api/v1/security/verify']), [
            'tfa_token' => $token,
            'code' => sprintf('%06d', ((int) (new Manager())->getCurrentOneTimePassword($user->auth_tf_key) + 1) % 1000000),
        ]);

        $I->seeResponseCodeIs(401);
        $I->seeRecord(User::class, ['id' => $user->id, 'auth_tf_failed_attempts' => 1]);
    }

    public function testApiVerifyNeedsTokenAndCode(FunctionalTester $I)
    {
        list($user) = $this->userWithRecoveryCodes($I);
        $token = $this->apiChallenge($I, $user);

        $I->sendAjaxPostRequest(Url::to(['/user/api/v1/security/verify']), ['tfa_token' => $token]);

        $I->seeResponseCodeIs(400);
    }

    public function testApiVerifyRefusesAForgedOrExpiredToken(FunctionalTester $I)
    {
        list($user) = $this->userWithRecoveryCodes($I);
        $code = (new Manager())->getCurrentOneTimePassword($user->auth_tf_key);

        $I->amGoingTo('send a token not encrypted with the application key');
        $I->sendAjaxPostRequest(Url::to(['/user/api/v1/security/verify']), [
            'tfa_token' => base64_encode(json_encode(['id' => $user->id, 'expire' => time() + 300])),
            'code' => $code,
        ]);
        $I->seeResponseCodeIs(401);

        $I->amGoingTo('send a genuine token that has expired');
        $I->sendAjaxPostRequest(Url::to(['/user/api/v1/security/verify']), [
            'tfa_token' => $this->token($user, time() - 1),
            'code' => $code,
        ]);
        $I->seeResponseCodeIs(401);
        $I->seeRecord(User::class, ['id' => $user->id, 'auth_tf_failed_attempts' => 0]);
    }

    public function testApiRecoveryCodeDisablesTwoFactor(FunctionalTester $I)
    {
        list($user, $codes) = $this->userWithRecoveryCodes($I);
        $token = $this->apiChallenge($I, $user);

        $I->sendAjaxPostRequest(Url::to(['/user/api/v1/security/recovery-code-verify']), [
            'tfa_token' => $token,
            'recovery_code' => $codes[0],
        ]);

        $I->seeResponseCodeIs(200);
        $I->assertTrue(json_decode($I->grabPageSource(), true)['success']);
        $I->assertArrayNotHasKey('token', json_decode($I->grabPageSource(), true));
        $this->seeTwoFactorDisabled($I, $user);

        $I->amGoingTo('use the same code again');
        $I->sendAjaxPostRequest(Url::to(['/user/api/v1/security/recovery-code-verify']), [
            'tfa_token' => $token,
            'recovery_code' => $codes[0],
        ]);
        $I->seeResponseCodeIs(401);
    }

    public function testApiWrongRecoveryCodeIsRefused(FunctionalTester $I)
    {
        list($user) = $this->userWithRecoveryCodes($I);
        $token = $this->apiChallenge($I, $user);

        $I->sendAjaxPostRequest(Url::to(['/user/api/v1/security/recovery-code-verify']), [
            'tfa_token' => $token,
            'recovery_code' => 'not-a-code',
        ]);

        $I->seeResponseCodeIs(401);
        $I->seeRecord(User::class, ['id' => $user->id, 'auth_tf_enabled' => 1]);
    }

    /**
     * @return array the user, with authenticator-app 2FA on, and its recovery codes
     */
    private function userWithRecoveryCodes(FunctionalTester $I)
    {
        /** @var User $user */
        $user = $I->grabFixture('user', 'user');
        $user->updateAttributes([
            'auth_tf_enabled' => true,
            'auth_tf_type' => 'google-authenticator',
            'auth_tf_key' => (new Manager())->generateSecretKey(),
        ]);
        $codes = Yii::$container->get(RecoveryCodeGeneratorService::class, [$user])->run();

        return [$user, $codes];
    }

    private function seeTwoFactorDisabled(FunctionalTester $I, User $user)
    {
        $I->seeRecord(User::class, [
            'id' => $user->id,
            'auth_tf_enabled' => 0,
            'auth_tf_key' => null,
            'auth_tf_type' => null,
        ]);
        $I->assertSame(0, (int) AuthTfRecoveryCode::find()->where(['user_id' => $user->id])->count());
    }

    private function submitCredentials(FunctionalTester $I, $login)
    {
        $I->amOnRoute('/user/security/login');
        $I->fillField('#loginform-login', $login);
        $I->fillField('#loginform-password', 'qwerty');
        $I->click('Sign in');
    }

    private function apiChallenge(FunctionalTester $I, User $user)
    {
        $I->sendAjaxPostRequest(Url::to(['/user/api/v1/security/login']), ['login' => $user->email, 'password' => 'qwerty']);

        return json_decode($I->grabPageSource(), true)['tfa_token'];
    }

    private function token(User $user, $expire)
    {
        return base64_encode(Yii::$app->security->encryptByKey(
            json_encode(['id' => $user->id, 'expire' => $expire]),
            Yii::$app->request->cookieValidationKey
        ));
    }
}
