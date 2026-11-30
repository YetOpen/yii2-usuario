<?php

use tests\_fixtures\UserFixture;
use yii\helpers\Url;

/**
 * A login form submitted with an invalid CSRF token (a login page left open until the browser lost
 * the CSRF cookie) answers 400, or, with Module::$redirectLoginOnInvalidCsrfToken, redirects to a
 * fresh login page. In both cases the credentials must not be checked.
 */
class LoginInvalidCsrfTokenCest
{
    /**
     * @var array the request component definition of the test application, restored after each test
     */
    private $requestDefinition;

    public function _before(FunctionalTester $I)
    {
        $I->haveFixtures(['user' => UserFixture::class]);
        // The test application disables the CSRF validation: these tests need it
        $this->requestDefinition = Yii::$app->getComponents()['request'];
        Yii::$app->set('request', array_merge($this->requestDefinition, ['enableCsrfValidation' => true]));
    }

    public function _after(FunctionalTester $I)
    {
        Yii::$app->getModule('user')->redirectLoginOnInvalidCsrfToken = false;
        Yii::$app->set('request', $this->requestDefinition);
    }

    public function testInvalidTokenAnswersBadRequestByDefault(FunctionalTester $I)
    {
        $user = $I->grabFixture('user', 'user');

        $I->amOnRoute('/user/security/login');
        $this->submitWithInvalidToken($I, $user->email);

        $I->seeResponseCodeIs(400);
        $I->assertTrue(Yii::$app->user->getIsGuest());
    }

    public function testInvalidTokenRedirectsToFreshLoginPage(FunctionalTester $I)
    {
        Yii::$app->getModule('user')->redirectLoginOnInvalidCsrfToken = true;
        $user = $I->grabFixture('user', 'user');

        $I->amOnRoute('/user/security/login');
        $I->amGoingTo('submit valid credentials with an invalid CSRF token');
        $this->submitWithInvalidToken($I, $user->email);

        $I->expectTo('see the login page again, with the notice, without being signed in');
        $I->seeResponseCodeIs(200);
        $I->seeInCurrentUrl('security%2Flogin');
        $I->see('The login page had expired. Please enter your credentials again.');
        $I->assertTrue(Yii::$app->user->getIsGuest());

        $I->amGoingTo('sign in from the fresh page');
        $I->fillField('#loginform-login', $user->email);
        $I->fillField('#loginform-password', 'qwerty');
        $I->click('Sign in');
        $I->see('Logout');
    }

    public function testValidTokenIsNotAffected(FunctionalTester $I)
    {
        Yii::$app->getModule('user')->redirectLoginOnInvalidCsrfToken = true;
        $user = $I->grabFixture('user', 'user');

        $I->amOnRoute('/user/security/login');
        $I->fillField('#loginform-login', $user->email);
        $I->fillField('#loginform-password', 'qwerty');
        $I->click('Sign in');

        $I->dontSee('The login page had expired.');
        $I->see('Logout');
    }

    public function testOtherActionsStillAnswerBadRequest(FunctionalTester $I)
    {
        Yii::$app->getModule('user')->redirectLoginOnInvalidCsrfToken = true;

        $I->sendAjaxPostRequest(Url::to(['/user/recovery/request']), [
            Yii::$app->request->csrfParam => 'not-the-token',
            'RecoveryForm' => ['email' => 'user@example.com'],
        ]);

        $I->seeResponseCodeIs(400);
    }

    private function submitWithInvalidToken(FunctionalTester $I, $login)
    {
        $I->submitForm('#LoginForm', [
            Yii::$app->request->csrfParam => 'not-the-token',
            'LoginForm[login]' => $login,
            'LoginForm[password]' => 'qwerty',
        ]);
    }
}
