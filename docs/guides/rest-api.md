# REST API Guide

This guide covers the new REST API endpoints introduced in yii2-usuario, starting with the login functionality.

## Security Controller

A new REST controller has been added under the namespace `Da\User\Controller\api\v1\SecurityController`. It handles authentication-related actions via API.

### Login Endpoint

The login endpoint allows users to authenticate via REST and receive an access token.

- **Endpoint**: POST `/user/api/v1/security/login`.
- **Request Body Parameters**:
    - `login`: The username or email.
    - `password`: The user's password.
- **Behavior**:
    - Validates credentials using the `LoginForm`.
    - On success: Logs the user in, updates `last_login_at` and `last_login_ip` (IP logging can be disabled via module config), triggers relevant events (`EVENT_BEFORE_LOGIN` and `EVENT_AFTER_LOGIN`), and returns a JSON response with the access token.
    - On failure: Triggers `EVENT_FAILED_LOGIN` and throws an `UnauthorizedHttpException`.
- **Response (Success):**
```json
{
    "token": "your_access_token_here"
}
```
The token is retrieved via the User's `getAccessToken()` method (see below for implementation details).
- **Notes:**
    - Two-factor authentication (2FA) support is planned but not yet implemented (see TODO in the code).
    - Authentication behaviors: Uses `CompositeAuth` for other actions, but `login` is exempt.
    - Ensure your application routes are configured to handle the /`user/api/v1/security/*` path.

### Impersonation Endpoints

An administrator can act as another user, e.g. to see what they see. This is the REST counterpart of
[switching identities](how-to-switch-identities.md): instead of swapping the web session, it hands out an access
token of that user.

- **Start**: POST `/user/api/v1/security/impersonate`, body `user_id`, with the administrator's own token. Returns
  `{"token": "..."}`.
    - `400`: `user_id` missing, or the administrator's own.
    - `401`: not authenticated.
    - `403`: the caller is not an administrator (or is blocked), `enableSwitchIdentities` is off, or the user is blocked or an
      administrator too.
    - `404`: no such user (told to administrators only).
- **End**: POST `/user/api/v1/security/end-impersonation`, with the administrator's own token. Returns
  `{"ended": 1}`, how many impersonations were still open.

Good to know:

- Both endpoints accept an access token only, never the web session cookie. They authenticate with
  `yii\filters\auth\CompositeAuth`, whose methods the application sets in its container; until it does, they answer
  `401`:
```php
'container' => [
    'definitions' => [
        \yii\filters\auth\CompositeAuth::class => [
            'authMethods' => [\yii\filters\auth\HttpBearerAuth::class],
        ],
    ],
],
```
- The token is only returned in the body, never set as a cookie. The client uses it in place of the administrator's
  own, which it keeps to come back.
- Ending revokes the token only if the application checks it at every authentication: put the log's id in the token
  and ask `ImpersonationService::isActive()` (see `getImpersonationToken()` below). Otherwise it stays valid until it
  expires.
- Ending closes every impersonation the administrator has open, on other devices too.
- Every impersonation is recorded in `{{%impersonation_log}}` (administrator, user, IP address, user agent, start and
  end), which needs the module's migrations. One that cannot be recorded does not start. `ended_at` stays empty when
  it was abandoned, e.g. by closing the browser. Switching identities from the web pages is not recorded there.
- `UserEvent::EVENT_BEFORE_SWITCH_IDENTITY` (throw to refuse) and `EVENT_AFTER_SWITCH_IDENTITY` are triggered on the
  controller, with the impersonated user as `$event->user`.

## User Model Updates

The `Da\User\Model\User` model now includes a new method for access token handling, primarily for API integrations.

### getAccessToken()
- **Signature**: `public function getAccessToken()`
- **Description**: Retrieves the user's access token. By default, this method throws a `NotSupportedException` to encourage implementation in a subclass or extension of the User model.
- **Implementation Example**: Override this method in your application's User model (e.g., if extending `Da\User\Model\User`):
```php
public function getAccessToken()
{
    // Implement your token logic here, e.g., generate or retrieve a JWT or API key
    return 'implemented_token';
}
```
- **Usage**: Called after successful login in the REST API to include the token in the response. Customize it to fit your authentication system (e.g., integrating with JWT or OAuth).

### getImpersonationToken()
- **Signature**: `public function getImpersonationToken(User $impersonator, ImpersonationLog $log)`
- **Description**: The token an administrator receives to act as this user. By default it is `getAccessToken()`, so it
  lasts as long as a login and leaving does not revoke it. Override it to issue a shorter-lived one that carries the
  log's id, and check that id where the token is accepted:
```php
public static function findIdentityByAccessToken($token, $type = null)
{
    $user = static::findOne($token->getClaim('uid'));
    if ($user !== null && $token->hasClaim('impersonation')) {
        // false once the administrator left, was blocked or is no longer an administrator
        $service = Yii::createObject(\Da\User\Service\ImpersonationService::class);
        return $service->isActive($token->getClaim('impersonation'), $user) ? $user : null;
    }
    return $user;
}
```

## Configuration Notes
To use the REST API:
- Ensure the module is configured in your `config.php` as usual: `'modules' => ['user' => ['class' => Da\User\Module::class]]`.
- No additional configuration is required for the basic login endpoint, but you may need to set up CORS or API-specific auth filters in your application.
- The RBAC endpoints (`api/v1/AuthController`) and the deprecated `rest/v1/SecurityController` authenticate with `sizeg\jwt\JwtHttpBearerAuth`. Its package is not installed with yii2-usuario: require it (`composer require sizeg/yii2-jwt:^2.0`) and configure its `jwt` application component, e.g. `'jwt' => ['class' => \sizeg\jwt\Jwt::class, 'key' => '<your secret key>']`. Without it, these endpoints fail with a class-not-found error.
- Events: The login process triggers standard FormEvent events, allowing custom logic before/after login.

For more on events or extending the module, refer to the Events section.

This feature enhances yii2-usuario for API-driven applications. Contributions or issues can be reported on GitHub.