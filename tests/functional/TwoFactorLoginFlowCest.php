<?php

use Da\TwoFA\Manager;
use Da\User\Model\User;
use Da\User\Service\TwoFactorEmailCodeGeneratorService;
use Da\User\Service\TwoFactorSmsCodeGeneratorService;
use tests\_fixtures\UserFixture;

/**
 * The web login with two factor authentication, end to end, for each kind of second factor:
 * the code really sent (e-mail, SMS) or computed from the user's secret (authenticator app)
 * signs the user in, and a wrong, empty or expired code does not.
 */
class TwoFactorLoginFlowCest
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

    public function testEmailCodeSignsIn(FunctionalTester $I)
    {
        $user = $this->enable($I->grabFixture('user', 'user'), 'email');

        $this->submitCredentials($I, $user->email);
        $I->see('Two factor authentication code');
        $I->assertSame($user->email, $I->grabLastSentEmail()->getSymfonyEmail()->getTo()[0]->getAddress());
        $this->submitCode($I, $this->grabLastEmailedCode($I));

        $I->assertEquals($user->id, Yii::$app->user->id);
    }

    public function testSmsCodeSignsIn(FunctionalTester $I)
    {
        $sender = FakeSmsSender::install();
        $user = $this->enable($I->grabFixture('user', 'user'), 'sms', ['auth_tf_mobile_phone' => '+390000000001']);

        $this->submitCredentials($I, $user->email);
        $I->see('Two factor authentication code');
        $I->assertSame('+390000000001', $sender->lastNumber);
        $this->submitCode($I, $sender->lastMessage);

        $I->assertEquals($user->id, Yii::$app->user->id);
        $I->expectTo('find the SMS code spent');
        $I->assertNull(Yii::$app->session->get(TwoFactorSmsCodeGeneratorService::SESSION_CODE));
    }

    public function testAuthenticatorAppCodeSignsIn(FunctionalTester $I)
    {
        $secret = (new Manager())->generateSecretKey();
        $user = $this->enable($I->grabFixture('user', 'user'), 'google-authenticator', ['auth_tf_key' => $secret]);

        $this->submitCredentials($I, $user->email);
        $I->see('Two factor authentication code');
        $I->expectTo('be sent nothing: the code comes from the app');
        $I->assertCount(0, $I->grabSentEmails());
        $this->submitCode($I, (new Manager())->getCurrentOneTimePassword($secret));

        $I->assertEquals($user->id, Yii::$app->user->id);
        $I->seeRecord(User::class, ['id' => $user->id, 'auth_tf_key' => $secret]);
    }

    public function testWrongAuthenticatorAppCodeIsRefused(FunctionalTester $I)
    {
        $secret = (new Manager())->generateSecretKey();
        $user = $this->enable($I->grabFixture('user', 'user'), 'google-authenticator', ['auth_tf_key' => $secret]);

        $this->submitCredentials($I, $user->email);
        $this->submitCode($I, $this->wrongCode((new Manager())->getCurrentOneTimePassword($secret)));

        $I->assertTrue(Yii::$app->user->getIsGuest());
        $I->see('Two factor authentication code');
        $I->seeRecord(User::class, ['id' => $user->id, 'auth_tf_failed_attempts' => 1]);
    }

    public function testWrongEmailCodeIsRefusedAndTheRightOneStillWorks(FunctionalTester $I)
    {
        $user = $this->enable($I->grabFixture('user', 'user'), 'email');

        $this->submitCredentials($I, $user->email);
        $code = $this->grabLastEmailedCode($I);
        $this->submitCode($I, $this->wrongCode($code));
        $I->assertTrue(Yii::$app->user->getIsGuest());

        $this->submitCode($I, $code);
        $I->assertEquals($user->id, Yii::$app->user->id);
    }

    public function testEmptyCodeIsRefused(FunctionalTester $I)
    {
        $user = $this->enable($I->grabFixture('user', 'user'), 'email');

        $this->submitCredentials($I, $user->email);
        $this->submitCode($I, '');

        $I->assertTrue(Yii::$app->user->getIsGuest());
        $I->see('Two factor authentication code');
        $I->expectTo('see that an empty code uses up no attempt');
        $I->seeRecord(User::class, ['id' => $user->id, 'auth_tf_failed_attempts' => 0]);
    }

    public function testExpiredEmailCodeIsRefused(FunctionalTester $I)
    {
        $user = $this->enable($I->grabFixture('user', 'user'), 'email');

        $this->submitCredentials($I, $user->email);
        $code = $this->grabLastEmailedCode($I);
        Yii::$app->session->set(TwoFactorEmailCodeGeneratorService::SESSION_CODE_TIME, date('Y-m-d H:i:s', time() - 301));
        $this->submitCode($I, $code);

        $I->assertTrue(Yii::$app->user->getIsGuest());
    }

    public function testExpiredSmsCodeIsRefused(FunctionalTester $I)
    {
        $sender = FakeSmsSender::install();
        $user = $this->enable($I->grabFixture('user', 'user'), 'sms', ['auth_tf_mobile_phone' => '+390000000001']);

        $this->submitCredentials($I, $user->email);
        $code = $sender->lastMessage;
        Yii::$app->session->set(TwoFactorSmsCodeGeneratorService::SESSION_CODE_TIME, date('Y-m-d H:i:s', time() - 301));
        $this->submitCode($I, $code);

        $I->assertTrue(Yii::$app->user->getIsGuest());
    }

    public function testWrongPasswordNeverReachesTheCodeStep(FunctionalTester $I)
    {
        $user = $this->enable($I->grabFixture('user', 'user'), 'email');

        $this->submitCredentials($I, $user->email, 'not-the-password');

        $I->dontSee('Two factor authentication code');
        $I->assertCount(0, $I->grabSentEmails(), 'No code must be sent before the password is right');
        $I->assertTrue(Yii::$app->user->getIsGuest());
    }

    public function testCodeStepWithoutCredentialsGoesBackToTheLoginForm(FunctionalTester $I)
    {
        $I->amOnRoute('/user/security/confirm');

        $I->seeInCurrentUrl('login');
        $I->assertCount(0, $I->grabSentEmails());
    }

    public function testBlockedUserIsNotSentACode(FunctionalTester $I)
    {
        $user = $this->enable($I->grabFixture('user', 'user'), 'email', ['blocked_at' => time()]);

        $this->submitCredentials($I, $user->email);

        $I->dontSee('Two factor authentication code');
        $I->assertCount(0, $I->grabSentEmails());
        $I->assertTrue(Yii::$app->user->getIsGuest());
    }

    public function testUserWithoutTwoFactorSignsInWithThePassword(FunctionalTester $I)
    {
        $user = $I->grabFixture('user', 'user');

        $this->submitCredentials($I, $user->email);

        $I->assertEquals($user->id, Yii::$app->user->id);
        $I->assertCount(0, $I->grabSentEmails());
    }

    private function enable(User $user, $type, array $attributes = [])
    {
        $user->updateAttributes(array_merge(['auth_tf_enabled' => true, 'auth_tf_type' => $type], $attributes));

        return $user;
    }

    private function submitCredentials(FunctionalTester $I, $login, $password = 'qwerty')
    {
        $I->amOnRoute('/user/security/login');
        $I->fillField('#loginform-login', $login);
        $I->fillField('#loginform-password', $password);
        $I->click('Sign in');
    }

    private function submitCode(FunctionalTester $I, $code)
    {
        $I->submitForm('#LoginForm', ['LoginForm[twoFactorAuthenticationCode]' => $code]);
    }

    private function grabLastEmailedCode(FunctionalTester $I)
    {
        $body = $I->grabLastSentEmail()->getSymfonyEmail()->getHtmlBody();
        $I->assertSame(1, preg_match('/<b>(\d{6})<\/b>/', $body, $matches), 'No code found in the e-mail');

        return $matches[1];
    }

    private function wrongCode($code)
    {
        return sprintf('%06d', ((int) $code + 1) % 1000000);
    }
}
