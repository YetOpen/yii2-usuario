<?php

namespace Da\User\Controller\api\v1;

use Da\User\Factory\MailFactory;
use Da\User\Helper\SecurityHelper;
use Da\User\Service\RecoveryCodeGeneratorService;
use Da\User\Service\TwoFactorDisableService;
use Da\User\Service\TwoFactorEmailCodeGeneratorService;
use Da\User\Service\TwoFactorQrCodeUriGeneratorService;
use Da\User\Service\TwoFactorSmsCodeGeneratorService;
use Da\User\Traits\ContainerAwareTrait;
use Da\User\Traits\ModuleAwareTrait;
use Yii;
use yii\filters\auth\CompositeAuth;
use yii\helpers\ArrayHelper;
use yii\rest\Controller;
use yii\web\ForbiddenHttpException;
use yii\web\UnauthorizedHttpException;

class SettingsController extends Controller
{
    use ContainerAwareTrait;
    use ModuleAwareTrait;

    public function behaviors()
    {
        $behaviors = parent::behaviors();

        $behaviors['authenticator'] = [
            'class' => CompositeAuth::class,
        ];

        return $behaviors;
    }

    public function actionTwoFactor()
    {
        if (!$this->module->enableTwoFactorAuthentication) {
            throw new ForbiddenHttpException(Yii::t('usuario', 'Application not configured for two factor authentication.'));
        }

        $user = Yii::$app->user->identity;

        $choice = Yii::$app->request->getBodyParam('choice', Yii::$app->request->getQueryParam('choice', 'google-authenticator'));

        switch ($choice) {
            case 'google-authenticator':
                // While two factor authentication is on, its secret is never handed out again: a bearer token
                // alone (a copied session, an impersonation token) must not be enough to clone the second factor.
                // Setting it up anew means disabling it first, which asks for the password.
                if ($user->auth_tf_enabled) {
                    throw new ForbiddenHttpException(Yii::t('usuario', 'Two factor authentication is already enabled.'));
                }
                // This service will automatically generate a base32 secret and save it
                // to $user->auth_tf_key if one doesn't exist yet, then returns the QR Image Data URI
                $uri = $this->make(TwoFactorQrCodeUriGeneratorService::class, [$user])->run();

                return [
                    'uri' => $uri,
                    'secret' => $user->auth_tf_key
                ];
            case 'email':
                $this->make(TwoFactorEmailCodeGeneratorService::class, [$user])->run();
                return ['message' => Yii::t('usuario', 'A code has been sent to your email')];
            case 'sms':
                $this->make(TwoFactorSmsCodeGeneratorService::class, [$user])->run();
                return ['message' => Yii::t('usuario', 'A code has been sent to your phone')];
            default:
                throw new \yii\base\InvalidParamException("Invalid 2FA choice");
        }
    }

    public function actionTwoFactorEnable()
    {
        if (!$this->module->enableTwoFactorAuthentication) {
            throw new ForbiddenHttpException(Yii::t('usuario', 'Application not configured for two factor authentication.'));
        }

        $user = Yii::$app->user->identity;
        // Turning the second factor on (or switching its channel) decides who will be able to sign in: the bearer
        // token is not enough, the current password is asked too
        $this->checkCurrentPassword($user);
        $code = Yii::$app->request->post('code');
        $choice = Yii::$app->request->post('choice', 'google-authenticator');

        $validators = $this->module->twoFactorAuthenticationValidators;
        $class = ArrayHelper::getValue($validators, $choice . '.class');
        $codeDurationTime = ArrayHelper::getValue($validators, $choice . '.codeDurationTime', 300);

        if (!$class) {
            throw new \yii\web\ServerErrorHttpException('2FA validator not configured properly.');
        }

        $object = $this->make($class, [$user, $code, $this->module->twoFactorAuthenticationCycles]);
        $success = $object->validate();

        $recoveryCodes = null;
        if ($success) {
            if (method_exists($object, 'clearCode')) {
                $object->clearCode();
            }
            $user->updateAttributes([
                'auth_tf_enabled' => '1',
                'auth_tf_type' => $choice
            ]);

            // Shown once, right after (re)enabling 2FA: only the hash of each code is
            // ever persisted, so this is the only response that will ever contain them.
            $recoveryCodes = $this->make(RecoveryCodeGeneratorService::class, [$user])->run();
        }

        return [
            'success' => $success,
            'message' => $success ? $object->getSuccessMessage() : $object->getUnsuccessMessage($codeDurationTime),
            'recovery_codes' => $recoveryCodes
        ];
    }

    /**
     * Invalidates the user's existing recovery codes and issues a fresh batch, e.g.
     * after the user has used some of them up or suspects they were exposed.
     */
    public function actionTwoFactorRecoveryCodesRegenerate()
    {
        if (!$this->module->enableTwoFactorAuthentication) {
            throw new ForbiddenHttpException(Yii::t('usuario', 'Application not configured for two factor authentication.'));
        }

        $user = Yii::$app->user->identity;

        if (!$user->auth_tf_enabled) {
            throw new ForbiddenHttpException(Yii::t('usuario', 'Two factor authentication is not enabled.'));
        }

        // Fresh recovery codes are a way past the second factor: they need the current password, not only the token
        $this->checkCurrentPassword($user);

        return [
            'recovery_codes' => $this->make(RecoveryCodeGeneratorService::class, [$user])->run()
        ];
    }

    /**
     * Turns two factor authentication off for the authenticated user, after they have
     * re-proved knowledge of their account password.
     *
     * The bearer token alone is deliberately not enough: removing a second factor is a
     * privilege de-escalation, so it is gated behind a credential the token holder does
     * not automatically possess. Unlike the web
     * {@see \Da\User\Controller\SettingsController::actionTwoFactorDisable()}, this goes
     * through {@see TwoFactorDisableService} so the chosen channel and every outstanding
     * recovery code are cleared too, not just the TOTP secret.
     */
    public function actionTwoFactorDisable()
    {
        if (!$this->module->enableTwoFactorAuthentication) {
            throw new ForbiddenHttpException(Yii::t('usuario', 'Application not configured for two factor authentication.'));
        }

        $user = Yii::$app->user->identity;

        if (!$user->auth_tf_enabled) {
            throw new ForbiddenHttpException(Yii::t('usuario', 'Two factor authentication is not enabled.'));
        }

        $this->checkCurrentPassword($user);

        $this->make(TwoFactorDisableService::class, [$user])->run();

        // Best-effort: the out-of-band signal that lets the legitimate user notice and react
        // if the disable was not theirs, but a mailer failure must not undo the disable that
        // already succeeded.
        try {
            MailFactory::makeTwoFactorDisabledMailerService($user)->run();
        } catch (\Throwable $e) {
            Yii::error("Failed to send 2FA-disabled notification to user {$user->id}: {$e->getMessage()}", __METHOD__);
        }

        return [
            'success' => true,
            'message' => Yii::t('usuario', 'Two factor authentication has been disabled.'),
        ];
    }

    /**
     * Asks the authenticated user to re-prove their account password (`password` in the body) before an action
     * that changes their second factor: the bearer token alone does not prove who is holding it.
     *
     * @throws ForbiddenHttpException when the account has no local password (created through a social network):
     *                                there is no credential to re-prove, so the action is refused rather than
     *                                falling through to a check that could never pass
     * @throws UnauthorizedHttpException when the password is wrong
     */
    protected function checkCurrentPassword($user)
    {
        if (empty($user->password_hash)) {
            throw new ForbiddenHttpException(Yii::t('usuario', 'Your account has no password set.'));
        }

        // TODO: rate-limit the actions that call this. Each call is an oracle for one password guess, and
        // yii\rest\Controller's rateLimiter behavior cannot be switched on until User implements
        // yii\filters\RateLimitInterface.
        /* @var $security SecurityHelper */
        $security = $this->make(SecurityHelper::class);

        // An empty password is refused here: yii\base\Security::validatePassword() throws on it (a 500, not a 401)
        $password = Yii::$app->request->post('password');
        if (!is_string($password) || $password === '' || !$security->validatePassword($password, $user->password_hash)) {
            throw new UnauthorizedHttpException(Yii::t('usuario', 'Current password is not valid'));
        }
    }
}
