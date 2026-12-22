<?php

use Da\User\Controller\api\v1\SettingsController;
use Da\User\Model\User;
use tests\_fixtures\UserFixture;
use yii\web\ForbiddenHttpException;
use yii\web\UnauthorizedHttpException;

/**
 * The REST settings API acts on the holder of the bearer token. Holding the token must not be enough to clone
 * or replace the second factor: the TOTP secret is never handed out again while 2FA is on, and enabling 2FA or
 * regenerating the recovery codes asks for the current password.
 *
 * The actions are called directly: what is tested is their own checks, not the authenticator in front of them.
 */
class ApiTwoFactorSettingsCest
{
    /** Password of the `user` fixture */
    private const PASSWORD = 'qwerty';

    public function _before(FunctionalTester $I)
    {
        $I->haveFixtures(['user' => UserFixture::class]);
        Yii::$app->getModule('user')->enableTwoFactorAuthentication = true;
    }

    public function _after(FunctionalTester $I)
    {
        Yii::$app->getModule('user')->enableTwoFactorAuthentication = false;
        Yii::$app->request->setBodyParams([]);
        Yii::$app->request->setQueryParams([]);
    }

    public function testTheSecretIsGivenWhileTwoFactorIsOff(FunctionalTester $I)
    {
        $this->signIn($I);

        $answer = $this->controller()->actionTwoFactor();

        $I->assertNotEmpty($answer['secret']);
    }

    public function testTheSecretIsNeverGivenWhileTwoFactorIsOn(FunctionalTester $I)
    {
        $user = $this->signIn($I);
        $user->updateAttributes(['auth_tf_enabled' => true, 'auth_tf_type' => 'google-authenticator', 'auth_tf_key' => 'SECRETSECRETSECR']);

        $I->expectThrowable(ForbiddenHttpException::class, function () {
            $this->controller()->actionTwoFactor();
        });
    }

    public function testEnablingWithoutThePasswordIsRefused(FunctionalTester $I)
    {
        $user = $this->signIn($I);
        Yii::$app->request->setBodyParams(['choice' => 'email', 'code' => '000000']);

        $I->expectThrowable(UnauthorizedHttpException::class, function () {
            $this->controller()->actionTwoFactorEnable();
        });
        $I->seeRecord(User::class, ['id' => $user->id, 'auth_tf_enabled' => 0]);
    }

    public function testEnablingWithAWrongPasswordIsRefused(FunctionalTester $I)
    {
        $this->signIn($I);
        Yii::$app->request->setBodyParams(['choice' => 'email', 'code' => '000000', 'password' => 'wrong']);

        $I->expectThrowable(UnauthorizedHttpException::class, function () {
            $this->controller()->actionTwoFactorEnable();
        });
    }

    public function testEnablingWithThePasswordChecksTheCode(FunctionalTester $I)
    {
        $user = $this->signIn($I);
        Yii::$app->request->setBodyParams(['choice' => 'email', 'code' => '000000', 'password' => self::PASSWORD]);

        $answer = $this->controller()->actionTwoFactorEnable();

        // Past the password the code decides: a wrong one is answered, not refused
        $I->assertFalse($answer['success']);
        $I->seeRecord(User::class, ['id' => $user->id, 'auth_tf_enabled' => 0]);
    }

    public function testRegeneratingTheRecoveryCodesNeedsThePassword(FunctionalTester $I)
    {
        $user = $this->signIn($I);
        $user->updateAttributes(['auth_tf_enabled' => true, 'auth_tf_type' => 'email']);

        $I->expectThrowable(UnauthorizedHttpException::class, function () {
            $this->controller()->actionTwoFactorRecoveryCodesRegenerate();
        });

        Yii::$app->request->setBodyParams(['password' => self::PASSWORD]);
        $answer = $this->controller()->actionTwoFactorRecoveryCodesRegenerate();
        $I->assertNotEmpty($answer['recovery_codes']);
    }

    public function testAnAccountWithoutAPasswordCannotEnable(FunctionalTester $I)
    {
        $user = $this->signIn($I);
        $user->updateAttributes(['password_hash' => '']);
        Yii::$app->request->setBodyParams(['choice' => 'email', 'code' => '000000', 'password' => '']);

        $I->expectThrowable(ForbiddenHttpException::class, function () {
            $this->controller()->actionTwoFactorEnable();
        });
    }

    private function signIn(FunctionalTester $I): User
    {
        /** @var User $user */
        $user = $I->grabFixture('user', 'user');
        Yii::$app->user->login($user);
        return $user;
    }

    private function controller(): SettingsController
    {
        return new SettingsController('api/v1/settings', Yii::$app->getModule('user'));
    }
}
