<?php

use Da\TwoFA\Manager;
use Da\User\Model\AuthTfRecoveryCode;
use Da\User\Model\User;
use Da\User\Service\TwoFactorEmailCodeGeneratorService;
use tests\_fixtures\UserFixture;
use yii\helpers\Url;

/**
 * Enabling and disabling two factor authentication from the account settings, for each kind
 * of second factor: the code really sent (e-mail, SMS) or computed from the secret shown in
 * the QR code (authenticator app) turns 2FA on and returns the recovery codes once.
 */
class TwoFactorSettingsFlowCest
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

    public function testEnableWithEmailCode(FunctionalTester $I)
    {
        $me = $I->grabFixture('user', 'user');
        $I->amLoggedInAs($me);

        $this->choose($I, $me->id, 'email');
        $I->seeResponseCodeIs(200);
        $I->assertSame($me->email, $I->grabLastSentEmail()->getSymfonyEmail()->getTo()[0]->getAddress());

        $response = $this->enable($I, $me->id, 'email', $this->grabLastEmailedCode($I));

        $I->assertTrue($response['success']);
        $this->seeRecoveryCodesIssued($I, $me, $response);
        $I->seeRecord(User::class, ['id' => $me->id, 'auth_tf_enabled' => 1, 'auth_tf_type' => 'email']);
        $I->expectTo('find the e-mail code spent once 2FA is on');
        $I->assertNull(Yii::$app->session->get(TwoFactorEmailCodeGeneratorService::SESSION_CODE));
    }

    public function testEnableWithSmsCode(FunctionalTester $I)
    {
        $me = $I->grabFixture('user', 'user');
        $sender = FakeSmsSender::install();
        $I->amLoggedInAs($me);

        $I->amGoingTo('set my number: a code is sent to it');
        $I->sendAjaxPostRequest(
            Url::to(['/user/settings/two-factor-mobile-phone', 'id' => $me->id]),
            ['mobilephone' => '+390000000001']
        );
        $I->assertSame('+390000000001', $sender->lastNumber);

        $response = $this->enable($I, $me->id, 'sms', $sender->lastMessage);

        $I->assertTrue($response['success']);
        $this->seeRecoveryCodesIssued($I, $me, $response);
        $I->seeRecord(User::class, [
            'id' => $me->id,
            'auth_tf_enabled' => 1,
            'auth_tf_type' => 'sms',
            'auth_tf_mobile_phone' => '+390000000001',
        ]);
    }

    public function testEnableWithAuthenticatorApp(FunctionalTester $I)
    {
        $me = $I->grabFixture('user', 'user');
        $I->amLoggedInAs($me);

        $I->amGoingTo('ask for the QR code: a secret is created for me');
        $this->choose($I, $me->id, 'google-authenticator');
        $I->seeResponseCodeIs(200);
        $I->assertStringContainsString('data:image/png;base64,', $I->grabPageSource());
        $secret = User::findOne($me->id)->auth_tf_key;
        $I->assertNotEmpty($secret);

        $response = $this->enable($I, $me->id, 'google-authenticator', (new Manager())->getCurrentOneTimePassword($secret));

        $I->assertTrue($response['success']);
        $this->seeRecoveryCodesIssued($I, $me, $response);
        $I->seeRecord(User::class, [
            'id' => $me->id,
            'auth_tf_enabled' => 1,
            'auth_tf_type' => 'google-authenticator',
            'auth_tf_key' => $secret,
        ]);
    }

    public function testEachSetupHasItsOwnSecret(FunctionalTester $I)
    {
        $me = $I->grabFixture('user', 'user');
        $I->amLoggedInAs($me);

        $this->choose($I, $me->id, 'google-authenticator');
        $first = User::findOne($me->id)->auth_tf_key;
        $this->choose($I, $me->id, 'google-authenticator');
        $last = User::findOne($me->id)->auth_tf_key;

        $I->assertNotSame($first, $last);
        $I->assertStringContainsString($last, $I->grabPageSource());
        $manager = new Manager();
        $I->assertFalse($this->enable($I, $me->id, 'google-authenticator', $manager->getCurrentOneTimePassword($first))['success']);
        $I->assertTrue($this->enable($I, $me->id, 'google-authenticator', $manager->getCurrentOneTimePassword($last))['success']);
    }

    public function testTheSecretOfTheActiveAuthenticatorIsKept(FunctionalTester $I)
    {
        $me = $I->grabFixture('user', 'user');
        $me->updateAttributes(['auth_tf_enabled' => true, 'auth_tf_type' => 'google-authenticator', 'auth_tf_key' => 'SECRETSECRETSECR']);
        $I->amLoggedInAs($me);

        $this->choose($I, $me->id, 'google-authenticator');

        $I->assertSame('SECRETSECRETSECR', User::findOne($me->id)->auth_tf_key);
    }

    public function testMovingFromEmailToTheAuthenticatorAppCreatesANewSecret(FunctionalTester $I)
    {
        $me = $I->grabFixture('user', 'user');
        $me->updateAttributes(['auth_tf_enabled' => true, 'auth_tf_type' => 'email', 'auth_tf_key' => 'SECRETSECRETSECR']);
        $I->amLoggedInAs($me);

        $this->choose($I, $me->id, 'google-authenticator');

        $I->assertNotSame('SECRETSECRETSECR', User::findOne($me->id)->auth_tf_key);
    }

    public function testWrongCodeDoesNotEnable(FunctionalTester $I)
    {
        $me = $I->grabFixture('user', 'user');
        $I->amLoggedInAs($me);

        $this->choose($I, $me->id, 'email');
        $response = $this->enable($I, $me->id, 'email', $this->wrongCode($this->grabLastEmailedCode($I)));

        $I->assertFalse($response['success']);
        $I->assertNull($response['recovery_codes']);
        $I->seeRecord(User::class, ['id' => $me->id, 'auth_tf_enabled' => 0]);
        $I->assertSame(0, (int) AuthTfRecoveryCode::find()->where(['user_id' => $me->id])->count());
    }

    public function testExpiredCodeDoesNotEnable(FunctionalTester $I)
    {
        $me = $I->grabFixture('user', 'user');
        $I->amLoggedInAs($me);

        $this->choose($I, $me->id, 'email');
        $code = $this->grabLastEmailedCode($I);
        Yii::$app->session->set(TwoFactorEmailCodeGeneratorService::SESSION_CODE_TIME, date('Y-m-d H:i:s', time() - 301));
        $response = $this->enable($I, $me->id, 'email', $code);

        $I->assertFalse($response['success']);
        $I->seeRecord(User::class, ['id' => $me->id, 'auth_tf_enabled' => 0]);
    }

    public function testUnknownChoiceIsABadRequest(FunctionalTester $I)
    {
        $me = $I->grabFixture('user', 'user');
        $I->amLoggedInAs($me);

        $I->sendAjaxPostRequest(
            Url::to(['/user/settings/two-factor-enable', 'id' => $me->id]),
            ['choice' => 'carrier-pigeon', 'code' => '000000']
        );

        $I->seeResponseCodeIs(400);
        $I->seeRecord(User::class, ['id' => $me->id, 'auth_tf_enabled' => 0]);
    }

    public function testSettingsAreForbiddenWhenTheModuleHasNoTwoFactor(FunctionalTester $I)
    {
        Yii::$app->getModule('user')->enableTwoFactorAuthentication = false;
        $me = $I->grabFixture('user', 'user');
        $I->amLoggedInAs($me);

        $this->choose($I, $me->id, 'email');
        $I->seeResponseCodeIs(403);
        $I->assertCount(0, $I->grabSentEmails());

        $I->sendAjaxPostRequest(
            Url::to(['/user/settings/two-factor-enable', 'id' => $me->id]),
            ['choice' => 'email', 'code' => '000000']
        );
        $I->seeResponseCodeIs(403);
    }

    public function testDisable(FunctionalTester $I)
    {
        $me = $I->grabFixture('user', 'user');
        $me->updateAttributes(['auth_tf_enabled' => true, 'auth_tf_type' => 'google-authenticator', 'auth_tf_key' => (new Manager())->generateSecretKey()]);
        $I->amLoggedInAs($me);

        $I->sendAjaxPostRequest(Url::to(['/user/settings/two-factor-disable', 'id' => $me->id]));

        $I->seeRecord(User::class, ['id' => $me->id, 'auth_tf_enabled' => 0, 'auth_tf_key' => null]);
    }

    public function testDisableCannotBeDoneWithAGetRequest(FunctionalTester $I)
    {
        $me = $I->grabFixture('user', 'user');
        $me->updateAttributes(['auth_tf_enabled' => true, 'auth_tf_type' => 'email']);
        $I->amLoggedInAs($me);

        $I->amOnRoute('/user/settings/two-factor-disable', ['id' => $me->id]);

        $I->seeResponseCodeIs(405);
        $I->seeRecord(User::class, ['id' => $me->id, 'auth_tf_enabled' => 1]);
    }

    public function testCannotDisableAnotherUsersTwoFactor(FunctionalTester $I)
    {
        $me = $I->grabFixture('user', 'user');
        $victim = $I->grabFixture('user', 'seconduser');
        $victim->updateAttributes(['auth_tf_enabled' => true, 'auth_tf_type' => 'email']);
        $I->amLoggedInAs($me);

        $I->sendAjaxPostRequest(Url::to(['/user/settings/two-factor-disable', 'id' => $victim->id]));

        $I->seeResponseCodeIs(403);
        $I->seeRecord(User::class, ['id' => $victim->id, 'auth_tf_enabled' => 1]);
    }

    public function testAfterDisablingThePasswordIsEnough(FunctionalTester $I)
    {
        $me = $I->grabFixture('user', 'user');
        $me->updateAttributes(['auth_tf_enabled' => true, 'auth_tf_type' => 'email']);
        $I->amLoggedInAs($me);
        $I->sendAjaxPostRequest(Url::to(['/user/settings/two-factor-disable', 'id' => $me->id]));
        Yii::$app->user->logout();

        $I->amOnRoute('/user/security/login');
        $I->fillField('#loginform-login', $me->email);
        $I->fillField('#loginform-password', 'qwerty');
        $I->click('Sign in');

        $I->assertEquals($me->id, Yii::$app->user->id);
        $I->assertCount(0, $I->grabSentEmails());
    }

    private function choose(FunctionalTester $I, $id, $choice)
    {
        $I->sendAjaxPostRequest(Url::to(['/user/settings/two-factor', 'id' => $id]), ['choice' => $choice]);
    }

    private function enable(FunctionalTester $I, $id, $choice, $code)
    {
        $I->sendAjaxPostRequest(
            Url::to(['/user/settings/two-factor-enable', 'id' => $id]),
            ['choice' => $choice, 'code' => $code]
        );
        $I->seeResponseCodeIs(200);

        return json_decode($I->grabPageSource(), true);
    }

    private function seeRecoveryCodesIssued(FunctionalTester $I, User $user, array $response)
    {
        $I->assertCount(10, $response['recovery_codes']);
        $stored = AuthTfRecoveryCode::find()->where(['user_id' => $user->id])->all();
        $I->assertCount(10, $stored);
        $I->expectTo('find only the hash of each code stored');
        foreach ($stored as $row) {
            $I->assertNotContains($row->code_hash, $response['recovery_codes']);
        }
        $matching = array_filter($stored, function ($row) use ($response) {
            return Yii::$app->security->validatePassword($response['recovery_codes'][0], $row->code_hash);
        });
        $I->assertCount(1, $matching, 'Each returned code must match exactly one stored hash');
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
