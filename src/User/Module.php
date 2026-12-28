<?php

/*
 * This file is part of the 2amigos/yii2-usuario project.
 *
 * (c) 2amigOS! <http://2amigos.us/>
 *
 * For the full copyright and license information, please view
 * the LICENSE file that was distributed with this source code.
 */

namespace Da\User;

use Da\User\Contracts\MailChangeStrategyInterface;
use Da\User\Controller\ProfileController;
use Da\User\Filter\AccessRuleFilter;
use Yii;
use yii\base\Module as BaseModule;
use yii\helpers\Html;

/**
 * This is the main module class of the yii2-usuario extension.
 */
class Module extends BaseModule
{
    /**
     * @var bool Enable the 'session history' function
     *           Using with {@see SessionHistoryDecorator}
     */
    public $enableSessionHistory = false;
    /**
     * @var int|bool The number of 'session history' records will be stored for user
     *               if equals false records will not be deleted
     */
    public $numberSessionHistory = false;
    /**
     * @var int|bool The time after which the expired 'session history' will be deleted
     *               if equals false records will not be deleted
     */
    public $timeoutSessionHistory = false;
    /**
     * @var bool whether to enable european G.D.P.R. compliance.
     *           This will add a few elements to comply with european general data protection regulation.
     *           This regulation affects to all companies in Europe a those companies outside that offer their
     *           services to the E.U.
     *           List of elements that will be added when this is enabled:
     *           - Checkbox to request consent on register form
     *           - Forgot me button in profile view.
     *           - Download my data button in profile
     */
    public $enableGdprCompliance = false;
    /**
     * @var null|array|string with the url to privacy policy.
     *                        Must be in the same format as yii/helpers/Url::to requires.
     */
    public $gdprPrivacyPolicyUrl = null;
    /**
     * @var array with the name of the user identity properties to be included when user request download of his data.
     *            Names can include relations like `profile.name`.
     *            GPDR says:
     *            > The data subject shall have the right to receive the personal data concerning him or her, which he
     *            > or she has provided to a controller, in a structured, commonly used and machine-readable format
     */
    public $gdprExportProperties = [
        'email',
        'username',
        'profile.public_email',
        'profile.name',
        'profile.gravatar_email',
        'profile.location',
        'profile.website',
        'profile.bio'
    ];
    /**
     * @var string prefix to be used as a replacement when user requests deletion of his data.
     */
    public $gdprAnonymizePrefix = 'GDPR';
    /**
     * @var bool if true, all registered users will be prompted to give consent if they have not gave it earlier.
     */
    public $gdprRequireConsentToAll = false;
    /**
     * @var null|string use this to customize the message that will appear as hint in the give consent checkbox
     */
    public $gdprConsentMessage;
    /**
     * @var array list of url that does not require explicit data processing consent
     *            to be accessed, like own profile, account... You can use wildcards like `route/to/*`. Do not prefix
     *            "/" required for redirection, they are used to match against action ids.
     *
     * @see AccessRuleFilter
     */
    public $gdprConsentExcludedUrls = [
        'user/settings/*'
    ];
    /**
     * @var bool whether to enable two factor authentication or not
     */
    public $enableTwoFactorAuthentication = false;
    /**
    * @var array list of permissions for which two factor authentication is mandatory
    */
    public $twoFactorAuthenticationForcedPermissions = [];
    /**
     * @var array list of channels for two factor authentication availables
     */
    public $twoFactorAuthenticationValidators = [];
    /**
     * @var int cycles of key generation are set on 30 sec. To avoid sync issues, increased validity up to 60 sec.
     * @see http://2fa-library.readthedocs.io/en/latest/
     */
    public $twoFactorAuthenticationCycles = 1;
    /**
     * @var int wrong two factor authentication codes a user can enter (web login code step
     *          or API verify) before the code step is locked for them; 0 disables the limit
     * @see \Da\User\Service\TwoFactorAttemptLimiter
     */
    public $twoFactorAuthenticationMaxAttempts = 5;
    /**
     * @var int seconds the code step stays locked after too many wrong codes, counted from
     *          the last one; also how long wrong codes are remembered
     */
    public $twoFactorAuthenticationLockoutTime = 300;
    /**
     * @var int wrong current passwords a signed-in user can enter through the REST settings API
     *          (`api/v1/settings`) before it stops checking them; 0 disables the limit
     * @see \Da\User\Service\PasswordAttemptLimiter
     */
    public $currentPasswordMaxAttempts = 5;
    /**
     * @var int seconds that check stays locked after too many wrong passwords, counted from the
     *          last one; also how long wrong passwords are remembered
     */
    public $currentPasswordLockoutTime = 300;
    /**
     * @var bool whether to allow auto login or not
     */
    public $enableAutoLogin = true;
    /**
     * @var bool whether to allow registration process or not
     */
    public $enableRegistration = true;
    /**
     * @var bool whether to allow registration process for social network or not
     */
    public $enableSocialNetworkRegistration = true;
    /**
     * @var bool whether a social network account not linked yet is linked at login to the existing user with the
     *           same e-mail even when {@see $enableSocialNetworkRegistration} is false (with registration enabled
     *           this always happens). Enable it only with providers whose e-mail addresses are verified and belong
     *           to your organization (e.g. a single-tenant Microsoft365 client).
     */
    public $socialNetworkLinkByEmail = false;
    /**
     * @var array roles granted from the identity provider's groups, by auth client id, then group id:
     *            `['microsoft365' => ['<group id>' => ['admin'], '<other group id>' => ['editor']]]`.
     *            For a client listed here, which must implement {@see \Da\User\Contracts\AuthClientGroupsInterface},
     *            every login aligns the user's roles named in its map with the groups (granted when in a mapped
     *            group, revoked otherwise); other roles are left alone. A login whose groups cannot be read is
     *            refused. Event {@see \Da\User\Event\SocialNetworkAuthEvent::EVENT_AFTER_ROLE_SYNC}.
     */
    public $socialNetworkGroupRoles = [];
    /**
     * @var bool whether a user unknown at social login (no linked account, no user with that e-mail) is created
     *           when its groups map to at least one role in {@see $socialNetworkGroupRoles}, even when
     *           {@see $enableSocialNetworkRegistration} is false. The user gets the e-mail as username and e-mail,
     *           a random password, is confirmed, and no mail is sent. Event
     *           {@see \Da\User\Event\SocialNetworkAuthEvent::EVENT_AFTER_CREATE_USER}.
     */
    public $socialNetworkCreateByGroup = false;
    /**
     * @var bool whether to send a welcome mail after the registration process for social network
     */
    public $sendWelcomeMailAfterSocialNetworkRegistration = true;
    /**
     * @var bool whether to force email confirmation to
     */
    public $enableEmailConfirmation = true;
    /**
     * @var bool whether to display flash messages or not
     */
    public $enableFlashMessages = true;
    /**
     * @var bool whether a login form submitted with an invalid CSRF token (typically a login page left open
     *           until the browser lost the CSRF cookie) redirects to a fresh login page, with a flash message,
     *           instead of answering "400 Unable to verify your data submission". The submitted credentials
     *           are discarded either way.
     */
    public $redirectLoginOnInvalidCsrfToken = false;
    /**
     * @var bool whether to be able to, as an admin, impersonate other users
     */
    public $enableSwitchIdentities = true;
    /**
     * @var bool whether to generate passwords automatically and remove the password field from the registration form
     */
    public $generatePasswords = false;
    /**
     * @var bool whether to allow login accounts with unconfirmed emails
     */
    public $allowUnconfirmedEmailLogin = false;
    /**
     * @var bool whether to enable password recovery or not
     */
    public $allowPasswordRecovery = true;
    /**
     * @var bool whether to enable password recovery from the admin console
     */
    public $allowAdminPasswordRecovery = true;
    /**
     * @var bool whether user can remove his account
     */
    public $allowAccountDelete = false;
    /**
     * @var string the class name of the strategy class to handle user's email change
     */
    public $emailChangeStrategy = MailChangeStrategyInterface::TYPE_DEFAULT;
    /**
     * @var int the time user will be auto logged in
     */
    public $rememberLoginLifespan = 1209600;
    /**
     * @var int the time before the confirmation token becomes invalid. Defaults to 24 hours
     */
    public $tokenConfirmationLifespan = 86400;
    /**
     * @var int the time before a recovery token is invalid. Defaults to 6 hours
     */
    public $tokenRecoveryLifespan = 21600;
    /**
     * @var array a list of admin usernames
     */
    public $administrators = [];
    /**
     * @var string the administrator permission name
     */
    public $administratorPermissionName;
    /**
     * @var int $profileVisibility Defines the level of user's profile page visibility.
     *          Defaults to ProfileController::PROFILE_VISIBILITY_OWNER meaning no-one except the user itself can view
     *          the profile. @see ProfileController constants for possible options
     */
    public $profileVisibility = ProfileController::PROFILE_VISIBILITY_OWNER;
    /**
     * @var string the route prefix
     */
    public $prefix = 'user';
    /**
     * @var array MailService configuration
     */
    public $mailParams = [];
    /**
     * @var int the cost parameter used by the Blowfish hash algorithm.
     *          The higher the value of cost, the longer it takes to generate the hash and to verify a password
     *          against it. Higher cost therefore slows down a brute-force attack. For best protection against
     *          brute-force attacks, set it to the highest value that is tolerable on production servers. The time taken
     *          to compute the hash doubles for every increment by one of $cost
     */
    public $blowfishCost = 10;
    /**
     * @var string Web controller namespace
     */
    public $controllerNamespace = 'Da\User\Controller';
    /**
     * @var string Console controller namespace
     */
    public $consoleControllerNamespace = 'Da\User\Command';
    /**
     * @var array the class map. How the container should load specific classes
     * @see Bootstrap::buildClassMap() for more details
     */
    public $classMap = [];
    /**
     * @var array the url rules (routes)
     */
    public $routes = [
        '<id:\d+>' => 'profile/show',
        '<action:(login|logout)>' => 'security/<action>',
        '<action:(register|resend)>' => 'registration/<action>',
        'confirm/<id:\d+>/<code:[A-Za-z0-9_-]+>' => 'registration/confirm',
        'forgot' => 'recovery/request',
        'forgot/<email:[a-zA-Z0-9_.±]+@[a-zA-Z0-9-]+.[a-zA-Z0-9-.]+>' => 'recovery/request',
        'recover/<id:\d+>/<code:[A-Za-z0-9_-]+>' => 'recovery/reset',
        'passkey/create' => 'user-entity/create-passkey',
        'passkey/challenge' => 'user-entity/create-passkey-challenge',
        'passkey/store' => 'user-entity/store-passkey',
        'passkey/index' => 'user-entity/index-passkey',
        'passkey/login' => 'user-entity/login-passkey',
        'passkey/update/<id:\d+>' => 'user-entity/update-passkey',
        'passkey/delete/<id:\d+>' => 'user-entity/delete-passkey',
    ];
    /**
     * @var string
     */
    public $viewPath = '@Da/User/resources/views';
    /**
     * @var string the session key name to impersonate users. Please, modify it for security reasons!
     */
    public $switchIdentitySessionKey = 'yuik_usuario';
    /**
     * @var integer If != NULL sets a max password age in days
     */
    public $maxPasswordAge;
    /**
     * @var boolean whether to restrict assignment of permissions to users
     */
    public $restrictUserPermissionAssignment = false;
    /**
     * @var boolean whether to disable IP logging into user table
     */
    public $disableIpLogging = false;
    /**
     * @var array Minimum requirements when a new password is automatically generated.
     *            Array structure: `requirement => minimum number characters`.
     *
     * Possible array keys:
     *  - lower: minimum number of lowercase characters;
     *  - upper: minimum number of uppercase characters;
     *  - digit: minimum number of digits;
     *  - special: minimum number of special characters;
     *  - min: minimum number of characters (= minimum length).
     */
    public $minPasswordRequirements = [
        'lower' => 1,
        'digit' => 1,
        'upper' => 1,
    ];
    /**
     * @var boolean Whether to enable REST APIs.
     */
    public $enableRestApi = false;

    /**
     * @var string Which class to use as authenticator for REST API.
     *             Possible values: `HttpBasicAuth`, `HttpBearerAuth` or `QueryParamAuth`.
     *             Default value = `yii\filters\auth\QueryParamAuth` class, therefore access tokens are sent as query parameter; for instance: `https://example.com/users?access-token=xxxxxxxx`.
     */
    public $authenticatorClass = 'yii\filters\auth\QueryParamAuth';
    /**
     * @var string Prefix for the pattern part of every rule for REST admin controller.
     */
    public $adminRestPrefix = 'user/api/v1';
    /**
     * @var string Prefix for the route part of every rule for REST admin controller.
     */
    public $adminRestRoutePrefix = 'user/api/v1';
    /**
     * @var array Routes for REST admin controller.
     */
    public $adminRestRoutes = [
        'GET,HEAD users/me' => 'user/me',
        'GET,HEAD users' => 'admin/index',
        'POST users' => 'admin/create',
        'PUT,PATCH users/<id>' => 'admin/update',
        'GET,HEAD users/<id>' => 'admin/view',
        'DELETE users/<id>' => 'admin/delete',
        'users/<action>/<id>' => 'admin/<action>',
        'users/<id>' => 'admin/options',
        'users' => 'admin/options',
    ];
    /**
     * @var array Routes for REST controllers.
     */
    public $restRoutes = [
        'POST login' => 'rest/v1/security/login',
        'GET roles' => 'api/v1/auth/roles',
        'GET permissions' => 'api/v1/auth/permissions',
        'GET roles-by-user' => 'api/v1/auth/roles-by-user',
        'GET permissions-by-user' => 'api/v1/auth/permissions-by-user',
        // Value is the controller/action relative to the `api/v1` the routePrefix already adds
        // (cf. adminRestRoutes' `admin/index`), so URL `user/api/v1/recovery/*` → route
        // `user/api/v1/recovery/*` → Da\User\Controller\api\v1\RecoveryController.
        'POST recovery/request' => 'recovery/request',
        'GET recovery/reset' => 'recovery/reset',
        'POST recovery/reset' => 'recovery/reset',
    ];

    /**
     * @var boolean Whether to enable the login using passkeys.
     */
    public $enablePasskeyLogin = false;

    /**
     * @var boolean Whether a passkey login must still be completed with the second factor for
     *              users that have two factor authentication enabled.
     *              Default `false`: a verified passkey (device possession + user verification, and
     *              phishing-resistant) is treated as a strong, self-sufficient authentication method.
     *              Set to `true` if an organisational/compliance policy mandates the second factor
     *              regardless of the login method; in that case a passkey login is refused for
     *              accounts with 2FA enabled and the user is asked to sign in with password + 2FA.
     */
    public $passkeyLoginRequiresTwoFactor = false;

    /**
     * @var boolean Whether to enable a modal that suggest the user to use a passkey.
     * This pop-up will be shown if the user doesn't have any passkeys, if the passkey login is enabled
     * and only after the login.
     */
    public $enablePasskeyPopUp = false;
    /**
     * @var boolean Whether to enable a modal that remembers the user that one (or more) of his
     * passkeys are expiring. This message will be shown after the login.
     */
    public $enablePasskeyExpiringNotification = false;


    /**
     * @var integer Time before the passkey will be eliminated since the last use.
     * Usually this time is set between 6 and 12 months.
     * This variable counts how many days before this will happen.
     */
    public $maxPasskeyAge = 365;

    /**
     * @var integer The maximum number of passkey for user.
     * Usually this value is set between 5 and 10 passkeys.
     */
    public $maxPasskeysForUser = 10;

    /**
     * @var integer The number of days before the user receives an alert saying that his passkey is expiring.
     * Usually this value is set between 15 and 30 days.
     */
    public $passkeyExpirationTimeLimit = 30;

    /**
     * @var int The maximum size of a profile image in bytes. Defaults to 16MB (MEDIUMBLOB limit).
     */
    public $maxProfileImageSize = 16 * 1024 * 1024;

    /**
     * @var string|null Name of the cookie the REST login action
     * ({@see \Da\User\Controller\api\v1\SecurityController::actionLogin}) sets with the issued
     * access token, in addition to returning it in the response body. Set to `null` (or an empty
     * string) to disable the cookie and only return the token in the body.
     */
    public $apiTokenCookieName = 'userToken';

    /**
     * @var int Lifetime, in seconds, of the {@see $apiTokenCookieName} cookie. Should match the
     * access token's own expiry so the cookie does not outlive/underlive the token. `0` emits a
     * session cookie. Defaults to 24h.
     */
    public $apiTokenCookieDuration = 86400;

    /**
     * @var string `SameSite` policy of the {@see $apiTokenCookieName} cookie: `Strict`, `Lax` or
     * `None` (`None` additionally requires HTTPS/`Secure`). Use `Lax` when an SSR frontend must
     * receive the cookie on top-level navigations.
     */
    public $apiTokenCookieSameSite = 'Strict';

    /**
     * @var bool When `true`, emit the {@see $apiTokenCookieName} cookie with its **raw** value (the
     * bare access token) via a manually built `Set-Cookie` header, so an external consumer (e.g. an
     * SSR/BFF layer) can read it and forward it as a `Bearer` token. When `false` (default) the
     * cookie is added through the response cookie collection, which — if `cookieValidationKey` is
     * set — wraps the value in Yii's signed/serialized envelope (readable only by this app).
     */
    public $apiTokenCookieRaw = false;

    /**
     * @var string|null Reset-link template for the **API** password-recovery flow
     * ({@see \Da\User\Controller\api\v1\RecoveryController}). An absolute URL to a decoupled
     * frontend's reset page containing a `{token}` placeholder, e.g.
     * `https://app.example.com/auth/reset?token={token}`; `{token}` is replaced with the recovery
     * token's {@see \Da\User\Model\Token::getApiToken() opaque form}.
     *
     * This is intentionally **backend configuration**, never a value supplied by the client: a
     * reset link is emailed to the account owner, so its host must be authoritative and cannot be
     * influenced by the caller (otherwise a request for someone else's address could carry a
     * phishing link). When `null`, the API request-recovery action cannot build a usable link and
     * logs an error while still returning a generic success (no user enumeration). The web flow is
     * unaffected — it keeps using `Token::getUrl()`.
     */
    public $passwordRecoveryUrl = null;

    /**
     * @return string with the hit to be used with the give consent checkbox
     */
    public function getConsentMessage()
    {
        $defaultConsentMessage = Yii::t(
            'usuario',
            'I agree processing of my personal data and the use of cookies to facilitate the operation of this site. For more information read our {privacyPolicy}',
            [
                'privacyPolicy' => Html::a(
                    Yii::t('usuario', 'privacy policy'),
                    $this->gdprPrivacyPolicyUrl,
                    ['target' => '_blank']
                ),
            ]
        );

        return $this->gdprConsentMessage ?: $defaultConsentMessage;
    }

    /**
     * @return bool
     */
    public function hasNumberSessionHistory()
    {
        return $this->numberSessionHistory !== false && $this->numberSessionHistory > 0;
    }

    /**
     * @return bool
     */
    public function hasTimeoutSessionHistory()
    {
        return $this->timeoutSessionHistory !== false && $this->timeoutSessionHistory > 0;
    }
}
