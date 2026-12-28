<?php

use Da\User\Controller\api\v1\SettingsController;
use Da\User\Form\SettingsForm;
use Da\User\Model\User;
use Da\User\Service\PasswordAttemptLimiter;
use Da\User\Service\TwoFactorAttemptLimiter;
use tests\_fixtures\UserFixture;
use yii\base\Event;
use yii\web\ForbiddenHttpException;
use yii\web\TooManyRequestsHttpException;
use yii\web\UnauthorizedHttpException;

/**
 * The REST settings API and the second factor: the TOTP secret is given only while 2FA is off and is new at each
 * setup; enabling and disabling 2FA and regenerating the recovery codes ask for the current password, checked a
 * limited number of times.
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
        Yii::$app->getModule('user')->currentPasswordMaxAttempts = 5;
        Event::off(SettingsForm::class, SettingsForm::EVENT_AFTER_VALIDATE);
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

    public function testEachSetupGivesANewSecret(FunctionalTester $I)
    {
        $user = $this->signIn($I);

        $first = $this->controller()->actionTwoFactor()['secret'];
        $second = $this->controller()->actionTwoFactor()['secret'];

        $I->assertNotSame($first, $second);
        $I->seeRecord(User::class, ['id' => $user->id, 'auth_tf_key' => $second]);
    }

    public function testAPasswordAcceptedByAnExtensionIsAccepted(FunctionalTester $I)
    {
        $user = $this->signIn($I);
        $this->acceptAlso('directory-password');

        // The second value is what an account whose password is only in the directory may hold
        foreach ([$user->password_hash, 'x'] as $hash) {
            $user->updateAttributes(['password_hash' => $hash, 'auth_tf_enabled' => true, 'auth_tf_type' => 'email']);

            Yii::$app->request->setBodyParams(['password' => 'directory-password']);
            $I->assertNotEmpty($this->controller()->actionTwoFactorRecoveryCodesRegenerate()['recovery_codes']);

            $this->expectRefusal($I, UnauthorizedHttpException::class, 'wrong');
        }
    }

    public function testTooManyWrongPasswordsLockTheCheck(FunctionalTester $I)
    {
        $user = $this->signIn($I);
        $user->updateAttributes(['auth_tf_enabled' => true, 'auth_tf_type' => 'email']);

        for ($i = 0; $i < 5; $i++) {
            $this->expectRefusal($I, UnauthorizedHttpException::class, 'wrong');
        }
        $this->expectRefusal($I, TooManyRequestsHttpException::class, self::PASSWORD);
        $I->expectTo('find the count of the two factor codes untouched');
        $I->seeRecord(User::class, ['id' => $user->id, 'auth_tf_failed_attempts' => 0]);

        $I->amGoingTo('try again once the lock is over');
        $user->updateAttributes(['password_last_failed_at' => time() - 301]);
        Yii::$app->request->setBodyParams(['password' => self::PASSWORD]);
        $I->assertNotEmpty($this->controller()->actionTwoFactorRecoveryCodesRegenerate()['recovery_codes']);
        $I->seeRecord(User::class, ['id' => $user->id, 'password_failed_attempts' => 0]);
    }

    public function testTheRightPasswordClearsTheCountAndAMissingOneIsNotCounted(FunctionalTester $I)
    {
        $user = $this->signIn($I);
        $user->updateAttributes(['auth_tf_enabled' => true, 'auth_tf_type' => 'email']);

        $this->expectRefusal($I, UnauthorizedHttpException::class, 'wrong');
        $this->expectRefusal($I, UnauthorizedHttpException::class, '');
        $this->expectRefusal($I, UnauthorizedHttpException::class, ['array']);
        $I->seeRecord(User::class, ['id' => $user->id, 'password_failed_attempts' => 1]);

        Yii::$app->request->setBodyParams(['password' => self::PASSWORD]);
        $this->controller()->actionTwoFactorRecoveryCodesRegenerate();
        $I->seeRecord(User::class, ['id' => $user->id, 'password_failed_attempts' => 0]);
    }

    public function testARefusedAttemptDoesNotExtendTheLock(FunctionalTester $I)
    {
        $user = $this->signIn($I);
        foreach ($this->limiters() as $class => [$attempts, $lastFailedAt]) {
            $since = time() - 100;
            $user->updateAttributes([$attempts => 5, $lastFailedAt => $since]);
            $limiter = new $class($user);

            $I->assertFalse($limiter->beginAttempt());
            $I->seeRecord(User::class, ['id' => $user->id, $attempts => 5, $lastFailedAt => $since]);
            $I->assertEqualsWithDelta(200, $limiter->getRemainingLockoutTime(), 2);
        }
    }

    public function testAnExpiredLockStartsANewCount(FunctionalTester $I)
    {
        $user = $this->signIn($I);
        foreach ($this->limiters() as $class => [$attempts, $lastFailedAt]) {
            $user->updateAttributes([$attempts => 5, $lastFailedAt => time() - 300]);
            $limiter = new $class($user);

            for ($i = 1; $i <= 5; $i++) {
                $I->assertTrue($limiter->beginAttempt());
                $I->seeRecord(User::class, ['id' => $user->id, $attempts => $i]);
            }
            $I->assertFalse($limiter->beginAttempt());
        }
    }

    public function testTheCountIsClearedEvenWhenTheModelWasLoadedBeforeTheAttempt(FunctionalTester $I)
    {
        $user = $this->signIn($I);
        foreach ($this->limiters() as $class => [$attempts, $lastFailedAt]) {
            $limiter = new $class(User::findOne($user->id));
            $limiter->beginAttempt();
            $limiter->reset();

            $I->seeRecord(User::class, ['id' => $user->id, $attempts => 0, $lastFailedAt => null]);
        }
    }

    public function testTheLimitCanBeSwitchedOff(FunctionalTester $I)
    {
        $user = $this->signIn($I);
        $user->updateAttributes(['auth_tf_enabled' => true, 'auth_tf_type' => 'email']);
        Yii::$app->getModule('user')->currentPasswordMaxAttempts = 0;

        for ($i = 0; $i < 7; $i++) {
            $this->expectRefusal($I, UnauthorizedHttpException::class, 'wrong');
        }
    }

    /**
     * @return array the columns each limiter keeps its count and time in
     */
    private function limiters(): array
    {
        return [
            TwoFactorAttemptLimiter::class => ['auth_tf_failed_attempts', 'auth_tf_last_failed_at'],
            PasswordAttemptLimiter::class => ['password_failed_attempts', 'password_last_failed_at'],
        ];
    }

    /**
     * Accepts one more password, the way yii2-usuario-ldap does.
     */
    private function acceptAlso(string $password): void
    {
        Event::on(SettingsForm::class, SettingsForm::EVENT_AFTER_VALIDATE, function (Event $event) use ($password) {
            if ($event->sender->current_password === $password) {
                $event->sender->clearErrors('current_password');
            }
        });
    }

    private function expectRefusal(FunctionalTester $I, string $exception, $password): void
    {
        Yii::$app->request->setBodyParams(['password' => $password]);
        $I->expectThrowable($exception, function () {
            $this->controller()->actionTwoFactorRecoveryCodesRegenerate();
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
