<?php

/*
 * This file is part of the 2amigos/yii2-usuario project.
 *
 * (c) 2amigOS! <http://2amigos.us/>
 *
 * For the full copyright and license information, please view
 * the LICENSE file that was distributed with this source code.
 */

namespace Da\User\Controller\api\v1;

use Da\User\Event\FormEvent;
use Da\User\Event\UserEvent;
use Da\User\Factory\MailFactory;
use Da\User\Form\LoginForm;
use Da\User\Model\AuthTfRecoveryCode;
use Da\User\Model\User;
use Da\User\Query\UserQuery;
use Da\User\Service\ImpersonationService;
use Da\User\Service\TwoFactorAttemptLimiter;
use Da\User\Service\TwoFactorDisableService;
use Da\User\Traits\ContainerAwareTrait;
use Da\User\Traits\ModuleAwareTrait;
use Yii;
use yii\filters\auth\CompositeAuth;
use yii\rest\Controller;
use yii\web\BadRequestHttpException;
use yii\web\Cookie;
use yii\web\ForbiddenHttpException;
use yii\web\NotFoundHttpException;
use yii\web\TooManyRequestsHttpException;
use yii\web\UnauthorizedHttpException;

class SecurityController extends Controller
{
    use ContainerAwareTrait;
    use ModuleAwareTrait;

    public function behaviors()
    {
        $behaviors = parent::behaviors();

        // Remove authentication filter added by parent (if any)
        unset($behaviors['authenticator']);

        $behaviors['authenticator'] = [
            'class' => CompositeAuth::class,
            'except' => ['login', 'verify', 'recovery-code-verify'],
        ];

        return $behaviors;
    }

    /**
     * {@inheritdoc}
     */
    public function beforeAction($action)
    {
        // Impersonation answers to an access token only. Without this, an application that configures
        // no authentication method for the `CompositeAuth` above would fall back to the web session
        // cookie, which the browser also sends with a request forged by another site.
        if (in_array($action->id, ['impersonate', 'end-impersonation'], true)) {
            Yii::$app->getUser()->enableSession = false;
            Yii::$app->getUser()->loginUrl = null;
            // Already loaded from the session when something read it earlier in the request.
            Yii::$app->getUser()->setIdentity(null);
        }

        return parent::beforeAction($action);
    }

    public function actionLogin()
    {
        /**
         * @var LoginForm $form
         */
        $form = $this->make(LoginForm::class);

        /**
         * @var FormEvent $event
         */
        $event = $this->make(FormEvent::class, [$form]);

        $form->load(Yii::$app->getRequest()->getBodyParams(), '');

        if ($form->validate()) {
            $user = $form->getUser();

            if ($this->module->enableTwoFactorAuthentication && $user->auth_tf_enabled) {
                $payload = json_encode(['id' => $user->id, 'expire' => time() + 300]);
                $tfaToken = Yii::$app->security->encryptByKey($payload, Yii::$app->request->cookieValidationKey);

                return [
                    'tfa_required' => true,
                    'tfa_token' => base64_encode($tfaToken),
                ];
            }
        }

        $this->trigger(FormEvent::EVENT_BEFORE_LOGIN, $event);
        if ($form->login()) {
            $form->getUser()->updateAttributes([
                'last_login_at' => time(),
                'last_login_ip' => $this->module->disableIpLogging ? '127.0.0.1' : Yii::$app->request->getUserIP(),
            ]);

            $this->trigger(FormEvent::EVENT_AFTER_LOGIN, $event);

            $token = $form->getUser()->getAccessToken();

            // Besides returning the token in the body, expose it as an httpOnly cookie so
            // clients can persist it without handling the token in JS.
            $this->sendAccessTokenCookie($token);

            return [
                'token' => $token,
            ];
        }
        $this->trigger(FormEvent::EVENT_FAILED_LOGIN, $event);

        throw new UnauthorizedHttpException("Login failed. You are unauthorized to perform actions");
    }

    public function actionVerify()
    {
        $body = Yii::$app->getRequest()->getBodyParams();
        $tfaToken = isset($body['tfa_token']) ? base64_decode($body['tfa_token']) : null;
        $code = isset($body['code']) ? $body['code'] : null;

        if (!$tfaToken || !$code) {
            throw new \yii\web\BadRequestHttpException('tfa_token and code are required');
        }

        $payloadJson = Yii::$app->security->decryptByKey($tfaToken, Yii::$app->request->cookieValidationKey);
        if (!$payloadJson) {
            throw new UnauthorizedHttpException('Invalid TFA token');
        }

        $payload = json_decode($payloadJson, true);
        if (!$payload || !isset($payload['id']) || !isset($payload['expire']) || time() > $payload['expire']) {
            throw new UnauthorizedHttpException('Expired or invalid TFA token');
        }

        $userQuery = $this->make(\Da\User\Query\UserQuery::class);
        $user = $userQuery->whereId($payload['id'])->one();

        if (!$user || !$user->auth_tf_enabled) {
            throw new UnauthorizedHttpException('Invalid user or TFA not enabled');
        }

        // Validate the code
        $validators = $this->module->twoFactorAuthenticationValidators;
        $type = $user->auth_tf_type;
        $class = \yii\helpers\ArrayHelper::getValue($validators, $type . '.class');

        if (!$class) {
            throw new \yii\web\ServerErrorHttpException('2FA validator not configured properly.');
        }

        /** @var TwoFactorAttemptLimiter $limiter */
        $limiter = $this->make(TwoFactorAttemptLimiter::class, [$user]);
        if (!$limiter->beginAttempt()) {
            throw new TooManyRequestsHttpException(Yii::t(
                'usuario',
                'Too many wrong codes. Please try again in {0} seconds.',
                [$limiter->getRemainingLockoutTime()]
            ));
        }

        $validator = $this->make($class, [$user, $code, $this->module->twoFactorAuthenticationCycles]);

        if (!$validator->validate()) {
            $codeDurationTime = \yii\helpers\ArrayHelper::getValue($validators, $type . '.codeDurationTime', 300);
            throw new UnauthorizedHttpException($validator->getUnsuccessLoginMessage($codeDurationTime));
        }
        $limiter->reset();
        if (method_exists($validator, 'clearCode')) {
            $validator->clearCode();
        }

        $user->updateAttributes([
            'last_login_at' => time(),
            'last_login_ip' => $this->module->disableIpLogging ? '127.0.0.1' : Yii::$app->request->getUserIP(),
        ]);

        $form = $this->make(LoginForm::class);
        $form->setUser($user);
        $event = $this->make(FormEvent::class, [$form]);
        $this->trigger(FormEvent::EVENT_AFTER_LOGIN, $event);

        $token = $user->getAccessToken();
        $this->sendAccessTokenCookie($token);

        return [
            'token' => $token,
        ];
    }

    /**
     * Uses a recovery code to turn two-factor authentication off — the escape hatch for
     * when the user's normal second-factor method is no longer reachable (e.g. a lost or
     * broken phone). This action does NOT log the user in: it only disables 2FA (TOTP
     * secret + every remaining recovery code, via {@see TwoFactorDisableService}) and
     * reports success/failure. The user is expected to call {@see actionLogin()} again
     * afterwards with the same username/password — which will now succeed without a 2FA
     * challenge, since `auth_tf_enabled` was already true (i.e. the credentials were
     * already correct the first time; only the second factor was missing) and is now
     * turned off. They should then re-enroll a working 2FA method.
     */
    public function actionRecoveryCodeVerify()
    {
        $body = Yii::$app->getRequest()->getBodyParams();
        $tfaToken = isset($body['tfa_token']) ? base64_decode($body['tfa_token']) : null;
        $recoveryCode = isset($body['recovery_code']) ? $body['recovery_code'] : null;

        if (!$tfaToken || !$recoveryCode) {
            throw new \yii\web\BadRequestHttpException('tfa_token and recovery_code are required');
        }

        $payloadJson = Yii::$app->security->decryptByKey($tfaToken, Yii::$app->request->cookieValidationKey);
        if (!$payloadJson) {
            throw new UnauthorizedHttpException('Invalid TFA token');
        }

        $payload = json_decode($payloadJson, true);
        if (!$payload || !isset($payload['id']) || !isset($payload['expire']) || time() > $payload['expire']) {
            throw new UnauthorizedHttpException('Expired or invalid TFA token');
        }

        $userQuery = $this->make(\Da\User\Query\UserQuery::class);
        $user = $userQuery->whereId($payload['id'])->one();

        if (!$user || !$user->auth_tf_enabled) {
            throw new UnauthorizedHttpException('Invalid user or TFA not enabled');
        }

        // Codes are hashed (see RecoveryCodeGeneratorService), so a matching one can only be
        // found by checking the submitted value against each stored hash in turn, not by a
        // direct lookup.
        $matchedCode = null;
        foreach (AuthTfRecoveryCode::find()->whereUserId($user->id)->whereUnused()->all() as $candidate) {
            if (Yii::$app->security->validatePassword($recoveryCode, $candidate->code_hash)) {
                $matchedCode = $candidate;
                break;
            }
        }

        if ($matchedCode === null) {
            throw new UnauthorizedHttpException('Invalid or already used recovery code');
        }

        $this->make(TwoFactorDisableService::class, [$user])->run();

        // TODO: record a security-audit event for this action (user id, ip, timestamp).
        // Disabling 2FA via a recovery code is exactly the path an attacker would take with
        // a leaked/stolen code, so — unlike an ordinary successful login — it must leave a
        // traceable record for later incident investigation, separate from normal login
        // logging (which only reflects the account that ended up logged in, not that its
        // second factor was just turned off).

        // Best-effort: the only out-of-band signal that lets the legitimate user notice
        // and react (re-enable 2FA, contact support) if they weren't the one who did this,
        // but a mailer failure must not undo the disable that already succeeded.
        try {
            MailFactory::makeTwoFactorDisabledMailerService($user)->run();
        } catch (\Throwable $e) {
            Yii::error("Failed to send 2FA-disabled notification to user {$user->id}: {$e->getMessage()}", __METHOD__);
        }

        return [
            'success' => true,
            'message' => Yii::t('usuario', 'Two factor authentication has been disabled. Please login again.'),
        ];
    }

    /**
     * Gives an administrator the access token to act as another user (body: `user_id`).
     *
     * The token is only returned, never set as a cookie: replacing the administrator's own one, and
     * keeping it to come back, is up to the client.
     *
     * A handler of `UserEvent::EVENT_BEFORE_SWITCH_IDENTITY` can refuse by throwing. In both events
     * `$event->user` is the impersonated user, and the signed-in user is the administrator.
     *
     * @throws BadRequestHttpException   without a `user_id`, or when it is the caller's own
     * @throws ForbiddenHttpException    when the caller may not impersonate that user
     * @throws NotFoundHttpException     when there is no such user
     * @throws UnauthorizedHttpException
     * @return array
     */
    public function actionImpersonate()
    {
        $impersonator = $this->requireIdentity();
        /** @var ImpersonationService $service */
        $service = $this->make(ImpersonationService::class);
        // Before looking the user up: anyone else must not learn which ids exist.
        $service->ensureAdministrator($impersonator);

        $userId = Yii::$app->getRequest()->getBodyParam('user_id');
        if (!is_scalar($userId) || !ctype_digit((string)$userId)) {
            throw new BadRequestHttpException('user_id is required');
        }
        /** @var User|null $user */
        $user = $this->make(UserQuery::class)->whereId((int)$userId)->one();
        if ($user === null) {
            throw new NotFoundHttpException(Yii::t('usuario', 'User not found.'));
        }
        $service->ensureAllowed($impersonator, $user);

        /** @var UserEvent $event */
        $event = $this->make(UserEvent::class, [$user]);
        $this->trigger(UserEvent::EVENT_BEFORE_SWITCH_IDENTITY, $event);
        $token = $service->start($impersonator, $user);
        $this->trigger(UserEvent::EVENT_AFTER_SWITCH_IDENTITY, $event);

        return ['token' => $token];
    }

    /**
     * Records that the administrator stopped acting as another user. Called with the
     * administrator's own token, which the client has put back.
     *
     * @throws ForbiddenHttpException
     * @throws UnauthorizedHttpException
     * @return array
     */
    public function actionEndImpersonation()
    {
        $impersonator = $this->requireIdentity();
        /** @var ImpersonationService $service */
        $service = $this->make(ImpersonationService::class);
        $service->ensureAdministrator($impersonator);

        return ['ended' => $service->end($impersonator)];
    }

    /**
     * {@inheritdoc}
     */
    protected function verbs()
    {
        return array_merge(parent::verbs(), [
            'impersonate' => ['POST'],
            'end-impersonation' => ['POST'],
        ]);
    }

    /**
     * The user the access token belongs to. Checked here too because the `CompositeAuth` above lets
     * everyone in when the application configures no authentication method for it.
     *
     * @throws UnauthorizedHttpException
     * @return User
     */
    protected function requireIdentity()
    {
        $identity = Yii::$app->getUser()->getIdentity();
        if (!$identity instanceof User) {
            throw new UnauthorizedHttpException('Your request was made with invalid credentials.');
        }

        return $identity;
    }

    /**
     * Sets the access token as an httpOnly cookie on the response, honouring the module options
     * ({@see Module::$apiTokenCookieName}, `apiTokenCookieDuration`, `apiTokenCookieSameSite`,
     * `apiTokenCookieRaw`). No-op when the cookie name is empty.
     *
     * @param string $token the access token to store
     */
    protected function sendAccessTokenCookie($token)
    {
        $name = $this->module->apiTokenCookieName;
        if (empty($name)) {
            return;
        }

        $duration = (int) $this->module->apiTokenCookieDuration;
        $expire = $duration > 0 ? time() + $duration : 0;
        $sameSite = $this->module->apiTokenCookieSameSite;
        $secure = Yii::$app->request->isSecureConnection;

        if ($this->module->apiTokenCookieRaw) {
            // Build the Set-Cookie header manually: the response cookie collection would sign the
            // value (serialized + HMAC) when cookieValidationKey is set, whereas an SSR/BFF layer
            // needs the bare token to forward it as a Bearer credential.
            $parts = [rawurlencode($name) . '=' . $token, 'Path=/'];
            if ($expire > 0) {
                $parts[] = 'Expires=' . gmdate('D, d-M-Y H:i:s', $expire) . ' GMT';
                $parts[] = 'Max-Age=' . $duration;
            }
            $parts[] = 'HttpOnly';
            if (!empty($sameSite)) {
                $parts[] = 'SameSite=' . $sameSite;
            }
            if ($secure) {
                $parts[] = 'Secure';
            }
            Yii::$app->response->headers->add('Set-Cookie', implode('; ', $parts));

            return;
        }

        Yii::$app->response->cookies->add(new Cookie([
            'name' => $name,
            'value' => $token,
            'httpOnly' => true,
            'secure' => $secure,
            'sameSite' => !empty($sameSite) ? $sameSite : Cookie::SAME_SITE_STRICT,
            'expire' => $expire,
        ]));
    }
}
