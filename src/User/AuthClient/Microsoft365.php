<?php

/*
 * This file is part of the 2amigos/yii2-usuario project.
 *
 * (c) 2amigOS! <http://2amigos.us/>
 *
 * For the full copyright and license information, please view
 * the LICENSE file that was distributed with this source code.
 */

namespace Da\User\AuthClient;

use Da\User\Contracts\AuthClientGroupsInterface;
use Da\User\Contracts\AuthClientInterface;
use Da\User\Traits\AuthClientUserIdTrait;
use yii\authclient\OAuth2;
use yii\web\HttpException;

/**
 * Microsoft365 allows authentication via Microsoft365 OAuth2 flow.
 * Before using Microsoft365 OAuth2 you must register your Microsoft Azure Application
 * @see https://portal.azure.com
 *
 * Note: the registered App must have the following:
 * -Authentication: 'Redirect URIs' set 'user/security/auth?authclient=microsoft365' as an absolute URL
 *  e.g. https://domain.com/index.php/user/security/auth?authclient=microsoft365
 * -API Permissions: 'Microsoft Graph' > 'User.Read'
 * -Decide whether the App should be
 *   single-tenant (only allow one Company to use it),
 *   multi-tenant (also allow other Companies to use it),
 *   personal account (allow accounts like xbox, skype etc. to use it)
 *   or both "multi-tenant and personal-account"
 * -In the Microsoft world even the Authorization URls are different dendinding if you allow single/multi/personal accounts.
 *  This client supports them: just set up the 'signInAudience' property (value for this it's in the manifest of your Azure App)
 *  accordingly to your needs; it defaults to the widest permissions available "AzureADandPersonalMicrosoftAccount"
 *  (details: https://learn.microsoft.com/en-us/entra/identity-platform/supported-accounts-validation)
 * -Single tenant: also set 'tenant' to the directory (tenant) id. The authorization and token URLs then become those
 *  of that tenant (the generic '/organizations' endpoint accepts accounts of any organization), and the ID token
 *  returned with the access token must belong to that tenant and to this app ('tid' and 'aud' claims), otherwise
 *  the login fails with a 403 error. The ID token comes straight from the token endpoint over TLS, so its signature
 *  is not checked (OpenID Connect Core §3.1.3.7).
 * -Groups: to receive the user's groups (see getGroups(), used by the module option 'socialNetworkGroupRoles'),
 *  add the 'groups' claim to the ID token in the app registration (Token configuration > Add groups claim, Group
 *  ID). Prefer "Groups assigned to the application": with many groups Entra sends a link instead of the list
 *  (overage), and getGroups() then returns null.
 *
 * Example application configuration:
 *
 * ```
 * 'components' => [
 *     ...
 *     'authClientCollection' => [
 *         'class' => 'yii\authclient\Collection',
 *         'clients' => [
 *             'microsoft365' => [
 *                 'class' => 'yii\authclient\clients\Microsoft365',
 *                 'clientId' => 'a5e19acd-dc50-4b0a-864a-d13b9347ddf9',
 *                 'clientSecret' => 'ljSAd89.lvk34NV-3t4v3_2kl_42Rt4klr234',
 *                 'signInAudience' => 'AzureADandPersonalMicrosoftAccount',
 *                 // single tenant instead:
 *                 // 'signInAudience' => 'AzureADMyOrg',
 *                 // 'tenant' => '0b0d1e2f-…',
 *             ],
 *         ],
 *     ]
 *     ...
 * ]
 * ```
 */
class Microsoft365 extends OAuth2 implements AuthClientInterface, AuthClientGroupsInterface
{
    use AuthClientUserIdTrait;

    public const ACCOUNT_TYPE_SINGLETENANT = 'AzureADMyOrg'; // Accounts in this organizational directory only (Single tenant)
    public const ACCOUNT_TYPE_MULTITENANT = 'AzureADMultipleOrgs'; // Accounts in any organizational directory (Any Microsoft Entra directory - Multitenant)
    public const ACCOUNT_TYPE_MULTITENANTANDPERSONAL = 'AzureADandPersonalMicrosoftAccount'; // Accounts in any organizational directory (Any Microsoft Entra directory - Multitenant) and personal Microsoft accounts (such as Skype, Xbox)
    public const ACCOUNT_TYPE_PERSONAL = 'PersonalMicrosoftAccount'; // Personal Microsoft accounts only

    /**
     * @var string Micrososft365 Graph API endpoint.
     */
    public $apiBaseUrl = 'https://graph.microsoft.com/v1.0';

    /**
     * @var string 'signInAudience' in Microsoft Azure App manifest
     */
    public $signInAudience;

    /**
     * @var string|null directory (tenant) id: when set, the authorization and token URLs of that tenant are used
     *                  and the ID token must belong to it and to this app (see the class description)
     */
    public $tenant;

    /**
     * {@inheritdoc}
     */
    public function init()
    {
        parent::init();

        if (is_null($this->scope)) {
            $this->scope = 'User.Read';
        }

        if (is_null($this->signInAudience)) {
            $this->signInAudience = self::ACCOUNT_TYPE_MULTITENANTANDPERSONAL;
        }

        // In the Microsoft world Authorization URls are different if you use single-tenant or multi-tenant (@see https://learn.microsoft.com/en-us/entra/identity-platform/supported-accounts-validation)
        // This OAuth2 client supports also these scenarios: just set up 'signInAudience' accordingly to your needs. It defaults to the widest "AzureADandPersonalMicrosoftAccount"
        switch ($this->signInAudience) {
            case self::ACCOUNT_TYPE_SINGLETENANT:
                $this->authUrl  = 'https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize';
                $this->tokenUrl = 'https://login.microsoftonline.com/organizations/oauth2/v2.0/token';
                break;
            case self::ACCOUNT_TYPE_PERSONAL:
                $this->authUrl  = 'https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize';
                $this->tokenUrl = 'https://login.microsoftonline.com/consumers/oauth2/v2.0/token';
                break;
            case self::ACCOUNT_TYPE_MULTITENANT:
            case self::ACCOUNT_TYPE_MULTITENANTANDPERSONAL:
            default:
                $this->authUrl  = 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize';
                $this->tokenUrl = 'https://login.microsoftonline.com/common/oauth2/v2.0/token';
        }

        if (!empty($this->tenant)) {
            $tenant = rawurlencode($this->tenant);
            $this->authUrl = "https://login.microsoftonline.com/{$tenant}/oauth2/v2.0/authorize";
            $this->tokenUrl = "https://login.microsoftonline.com/{$tenant}/oauth2/v2.0/token";
        }
    }

    /**
     * {@inheritdoc}
     */
    public function fetchAccessToken($authCode, array $params = [])
    {
        $token = parent::fetchAccessToken($authCode, $params);
        if (!empty($this->tenant)) {
            $this->checkIdToken($token->getParam('id_token'));
        }

        return $token;
    }

    /**
     * Refuses an ID token of another tenant or of another app.
     *
     * @param  string|null   $idToken
     * @throws HttpException
     */
    protected function checkIdToken($idToken)
    {
        $claims = static::decodeJwtPayload($idToken);
        if (($claims['tid'] ?? null) !== $this->tenant || ($claims['aud'] ?? null) !== $this->clientId) {
            throw new HttpException(403, 'The Microsoft ID token does not belong to the configured tenant and app.');
        }
    }

    /**
     * The object ids of the user's groups, from the `groups` claim of the ID token returned with the access token.
     *
     * @return string[]|null empty when the claim is absent (no group, or the claim is not configured); null when
     *                       Entra sent a link instead of the list (overage) or there is no ID token
     */
    public function getGroups()
    {
        $token = $this->getAccessToken();
        $idToken = $token === null ? null : $token->getParam('id_token');
        if (empty($idToken)) {
            return null;
        }
        $claims = static::decodeJwtPayload($idToken);
        if ($claims === [] || isset($claims['_claim_names']['groups']) || !empty($claims['hasgroups'])) {
            return null;
        }
        $groups = $claims['groups'] ?? [];

        return is_array($groups) ? array_values(array_map('strval', $groups)) : null;
    }

    /**
     * Claims of a JWT, without verifying its signature.
     *
     * @param  string|null $jwt
     * @return array       empty when the token is malformed
     */
    public static function decodeJwtPayload($jwt)
    {
        $parts = explode('.', (string)$jwt);
        if (count($parts) !== 3) {
            return [];
        }
        $payload = strtr($parts[1], '-_', '+/');
        $json = base64_decode(str_pad($payload, (int)(ceil(strlen($payload) / 4) * 4), '='), true);
        $claims = $json === false ? null : json_decode($json, true);

        return is_array($claims) ? $claims : [];
    }

    /**
     * {@inheritdoc}
     */
    protected function initUserAttributes()
    {
        return $this->api('me', 'GET');
    }

    /**
     * {@inheritdoc}
     */
    public function applyAccessTokenToRequest($request, $accessToken)
    {
        $request->headers->set('Authorization', 'Bearer '.$accessToken->getToken());
    }

    /**
     * {@inheritdoc}
     */
    protected function defaultName()
    {
        return 'microsoft365';
    }

    /**
     * {@inheritdoc}
     */
    protected function defaultTitle()
    {
        return 'Microsoft 365';
    }

    /**
     * {@inheritdoc}
     */
    public function getEmail()
    {
        $attributes = $this->getUserAttributes();
        $email = trim((string)($attributes['mail'] ?? ''));
        if ($email === '') {
            // accounts without a mailbox: the user principal name is the sign-in address
            $email = trim((string)($attributes['userPrincipalName'] ?? ''));
        }

        return $email === '' ? null : $email;
    }

    /**
     * {@inheritdoc}
     */
    public function getUsername()
    {
        return $this->getUserAttributes()['userPrincipalName'] ?? null;
    }

}
