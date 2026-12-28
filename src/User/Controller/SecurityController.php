<?php

/*
 * This file is part of the 2amigos/yii2-usuario project.
 *
 * (c) 2amigOS! <http://2amigos.us/>
 *
 * For the full copyright and license information, please view
 * the LICENSE file that was distributed with this source code.
 */

namespace Da\User\Controller;

use Da\User\Contracts\AuthClientInterface;
use Da\User\Event\FormEvent;
use Da\User\Event\UserEvent;
use Da\User\Factory\MailFactory;
use Da\User\Form\LoginForm;
use Da\User\Model\AuthTfRecoveryCode;
use Da\User\Model\User;
use Da\User\Query\SocialNetworkAccountQuery;
use Da\User\Service\SocialNetworkAccountConnectService;
use Da\User\Service\SocialNetworkAuthenticateService;
use Da\User\Service\TwoFactorDisableService;
use Da\User\Traits\ContainerAwareTrait;
use Da\User\Traits\ModuleAwareTrait;
use Yii;
use yii\authclient\AuthAction;
use yii\base\InvalidConfigException;
use yii\base\InvalidParamException;
use yii\base\Module;
use yii\filters\AccessControl;
use yii\filters\VerbFilter;
use yii\helpers\ArrayHelper;
use yii\web\Controller;
use yii\web\Response;
use yii\widgets\ActiveForm;

class SecurityController extends Controller
{
    use ContainerAwareTrait;
    use ModuleAwareTrait;

    /**
     * Session key of the login waiting for its second factor: see {@see storePendingTwoFactorLogin()}
     */
    const PENDING_TWO_FACTOR_LOGIN = 'credentials';

    protected $socialNetworkAccountQuery;
    /**
     * @var int seconds during which a password verified at the first step of a two factor login allows the code
     * step (`confirm`) and the recovery-code step. Afterwards the user is sent back to the login form.
     */
    public $twoFactorPendingLoginLifetime = 600;

    /**
     * SecurityController constructor.
     *
     * @param string                    $id
     * @param Module                    $module
     * @param SocialNetworkAccountQuery $socialNetworkAccountQuery
     * @param array                     $config
     */
    public function __construct(
        $id,
        Module $module,
        SocialNetworkAccountQuery $socialNetworkAccountQuery,
        array $config = []
    ) {
        $this->socialNetworkAccountQuery = $socialNetworkAccountQuery;
        parent::__construct($id, $module, $config);
    }

    /**
     * {@inheritdoc}
     */
    public function behaviors()
    {
        return [
            'access' => [
                'class' => AccessControl::class,
                'rules' => [
                    [
                        'allow' => true,
                        'actions' => ['login', 'confirm', 'recovery-code', 'auth'],
                        'roles' => ['?'],
                    ],
                    [
                        // confirm and recovery-code send a signed-in user home themselves
                        // (e.g. a stale code form submitted from another tab).
                        'allow' => true,
                        'actions' => ['login', 'confirm', 'recovery-code', 'auth', 'logout'],
                        'roles' => ['@'],
                    ],
                ],
            ],
            'verbs' => [
                'class' => VerbFilter::class,
                'actions' => [
                    'logout' => ['post'],
                ],
            ],
        ];
    }

    /**
     * With Module::$redirectLoginOnInvalidCsrfToken, a login form submitted with an invalid CSRF token is
     * answered with a redirect to a fresh login page instead of a 400 error. The request is never processed.
     *
     * {@inheritdoc}
     */
    public function beforeAction($action)
    {
        $request = Yii::$app->request;
        if (
            $this->module->redirectLoginOnInvalidCsrfToken
            && $action->id === 'login'
            && $this->enableCsrfValidation
            && $request->enableCsrfValidation
            && $request->getIsPost()
            && !$request->validateCsrfToken()
        ) {
            if ($this->module->enableFlashMessages && !$request->getIsAjax()) {
                Yii::$app->session->setFlash(
                    'warning',
                    Yii::t('usuario', 'The login page had expired. Please enter your credentials again.')
                );
            }
            // A new GET renders the form with a new token and sets its cookie.
            Yii::$app->response->redirect(['/' . $this->getUniqueId() . '/login']);

            return false;
        }

        return parent::beforeAction($action);
    }

    /**
     * {@inheritdoc}
     */
    public function actions()
    {
        return [
            'auth' => [
                'class' => AuthAction::class,
                // if user is not logged in, will try to log him in, otherwise
                // will try to connect social account to user.
                'successCallback' => Yii::$app->user->isGuest
                    ? [$this, 'authenticate']
                    : [$this, 'connect'],
            ],
        ];
    }

    /**
     * Controller action responsible for handling login page and actions.
     *
     * @throws InvalidConfigException
     * @throws InvalidParamException
     * @return array|string|Response
     */
    public function actionLogin()
    {
        if (!Yii::$app->user->getIsGuest()) {
            return $this->goHome();
        }

        /**
        * @var LoginForm $form
        */
        $form = $this->make(LoginForm::class);

        /**
        * @var FormEvent $event
        */
        $event = $this->make(FormEvent::class, [$form]);

        if (Yii::$app->request->isAjax && $form->load(Yii::$app->request->post())) {
            Yii::$app->response->format = Response::FORMAT_JSON;

            $errors = ActiveForm::validate($form);
            if (empty($errors)) {
                return $errors;
            }
            $this->trigger(FormEvent::EVENT_FAILED_LOGIN, $event);
            return $errors;
        }

        if ($form->load(Yii::$app->request->post())) {
            if ($this->module->enableTwoFactorAuthentication && $form->validate()) {
                $user = $form->getUser();

                if ($user->auth_tf_enabled) {
                    // A code still pending for this user is kept: the code step reuses it,
                    // so submitting the password again does not send another e-mail / SMS.
                    $this->storePendingTwoFactorLogin($form);
                    return $this->redirect(['confirm']);
                }
            }

            $this->trigger(FormEvent::EVENT_BEFORE_LOGIN, $event);
            if ($form->login()) {
                $form->getUser()->updateAttributes([
                    'last_login_at' => time(),
                    'last_login_ip' => $this->module->disableIpLogging ? '127.0.0.1' : Yii::$app->request->getUserIP(),
                ]);

                $this->trigger(FormEvent::EVENT_AFTER_LOGIN, $event);

                // Offer the "register a passkey" pop-up only when the feature and the pop-up are both
                // enabled and the user has no passkey yet. `isset()` on the declared property is always
                // true, so the flag has to be read directly. count() may be a string on some drivers.
                if (!Yii::$app->user->isGuest
                    && $this->module->enablePasskeyLogin
                    && $this->module->enablePasskeyPopUp
                    && \Da\User\Model\UserEntity::find()->where(['user_id' => Yii::$app->user->id])->count() == 0) {
                    Yii::$app->session->set('passkey_pop-up', true);
                }

                return $this->goBack();
            }
            $this->trigger(FormEvent::EVENT_FAILED_LOGIN, $event);
        }

        return $this->render(
            'login',
            [
                'model' => $form,
                'module' => $this->module,
            ]
        );
    }

    public function actionConfirm()
    {
        if (!Yii::$app->user->getIsGuest()) {
            return $this->goHome();
        }

        $user = $this->findPendingTwoFactorUser();
        if ($user === null) {
            return $this->redirect(['login']);
        }

        $credentials = Yii::$app->session->get(self::PENDING_TWO_FACTOR_LOGIN);
        /**
        * @var LoginForm $form
        */
        $form = $this->make(LoginForm::class);
        $form->login = $credentials['login'];
        // The password was verified at the first step and is not kept: only the code is checked here.
        $form->setUser($user);
        $form->setPasswordVerified(true);
        // "Remember me" was chosen at the first step: the code form does not ask again.
        $form->rememberMe = !empty($credentials['rememberMe']);
        $form->setScenario('2fa');

        /**
        * @var FormEvent $event
        */
        $event = $this->make(FormEvent::class, [$form]);

        if (Yii::$app->request->isAjax && $form->load(Yii::$app->request->post())) {
            Yii::$app->response->format = Response::FORMAT_JSON;

            // The code is checked only when the form is submitted. Checking it here too counted every wrong code
            // twice (the field's AJAX validation, then the submit), so the lockout came after half the attempts;
            // an AJAX check that did not count would let anyone try codes without limit.
            return ActiveForm::validate($form, array_diff($form->activeAttributes(), ['twoFactorAuthenticationCode']));
        }

        if ($form->load(Yii::$app->request->post())) {
            $this->trigger(FormEvent::EVENT_BEFORE_LOGIN, $event);

            if ($form->login()) {
                Yii::$app->session->set(self::PENDING_TWO_FACTOR_LOGIN, null);
                $this->clearTwoFactorCode($form->getUser());

                $form->getUser()->updateAttributes(['last_login_at' => time()]);

                $this->trigger(FormEvent::EVENT_AFTER_LOGIN, $event);

                return $this->goBack();
            }
            $this->trigger(FormEvent::EVENT_FAILED_LOGIN, $event);
        } else {
            $module = Yii::$app->getModule('user');
            $validators = $module->twoFactorAuthenticationValidators;
            $tfType = $user->getAuthTfType();

            $class = ArrayHelper::getValue($validators, $tfType.'.class');
            $object = $this
                ->make($class, [$user, null, $this->module->twoFactorAuthenticationCycles]);

            // One code per challenge: showing the form again (a reload) must not send
            // another e-mail / SMS while the one already sent is still valid.
            if (!method_exists($object, 'hasPendingCode') || !$object->hasPendingCode()) {
                $object->generateCode();
            }
        }

        return $this->render(
            'confirm',
            [
                'model' => $form,
                'module' => $this->module
            ]
        );
    }

    /**
     * Uses a recovery code to turn two-factor authentication off — the escape hatch for
     * when the user's normal second factor is no longer reachable (e.g. a lost or broken
     * phone). Mirrors {@see \Da\User\Controller\api\v1\SecurityController::actionRecoveryCodeVerify()}
     * for the session-based web login: it does NOT log the user in, it only disables 2FA
     * (via {@see TwoFactorDisableService}) and sends them back to the login form, since the
     * credentials they already gave in {@see actionLogin()} are still valid and will now
     * succeed without a 2FA challenge.
     */
    public function actionRecoveryCode()
    {
        if (!Yii::$app->user->getIsGuest()) {
            return $this->goHome();
        }

        $user = $this->findPendingTwoFactorUser();
        if ($user === null) {
            return $this->redirect(['login']);
        }

        if (Yii::$app->request->isPost) {
            $recoveryCode = trim((string) Yii::$app->request->post('recoveryCode'));

            if ($recoveryCode === '') {
                Yii::$app
                    ->getSession()
                    ->setFlash('danger', Yii::t('usuario', 'Please enter a recovery code.'));
            } else {
                // Codes are hashed (see RecoveryCodeGeneratorService), so a matching one can
                // only be found by checking the submitted value against each stored hash in
                // turn, not by a direct lookup.
                $matchedCode = null;
                foreach (AuthTfRecoveryCode::find()->whereUserId($user->id)->whereUnused()->all() as $candidate) {
                    if (Yii::$app->security->validatePassword($recoveryCode, $candidate->code_hash)) {
                        $matchedCode = $candidate;
                        break;
                    }
                }

                if ($matchedCode !== null) {
                    $this->make(TwoFactorDisableService::class, [$user])->run();

                    // Best-effort: the only out-of-band signal that lets the legitimate user
                    // notice and react (re-enable 2FA, contact support) if they weren't the one
                    // who did this, but a mailer failure must not undo the disable that already
                    // succeeded.
                    try {
                        MailFactory::makeTwoFactorDisabledMailerService($user)->run();
                    } catch (\Throwable $e) {
                        Yii::error("Failed to send 2FA-disabled notification to user {$user->id}: {$e->getMessage()}", __METHOD__);
                    }

                    Yii::$app->session->set(self::PENDING_TWO_FACTOR_LOGIN, null);
                    Yii::$app
                        ->getSession()
                        ->setFlash(
                            'success',
                            Yii::t('usuario', 'Two factor authentication has been disabled. Please log in again.')
                        );

                    return $this->redirect(['login']);
                }

                Yii::$app
                    ->getSession()
                    ->setFlash('danger', Yii::t('usuario', 'Invalid or already used recovery code.'));
            }
        }

        return $this->render(
            'recovery-code',
            [
                'module' => $this->module,
            ]
        );
    }

    /**
     * Records in the session that the user of the form passed the password step of a two factor login.
     *
     * The password itself is never stored: the session lives in the session storage (files, Redis, a database)
     * and may end up in logs or error reports, and the code step does not need it. `login` is kept as typed, for
     * the applications that read it (e.g. to throttle the code step per user). A fingerprint of the password hash
     * ({@see passwordFingerprint()}) lets the code step notice a password changed in between.
     *
     * @param LoginForm $form a form whose password has just been validated
     */
    protected function storePendingTwoFactorLogin(LoginForm $form)
    {
        Yii::$app->session->set(self::PENDING_TWO_FACTOR_LOGIN, [
            'login' => $form->login,
            'user_id' => $form->getUser()->id,
            'verified_at' => time(),
            'password_fingerprint' => $this->passwordFingerprint($form->getUser()),
            'rememberMe' => (bool) $form->rememberMe,
        ]);
    }

    /**
     * @param User $user
     * @return string an HMAC of the user's password hash, keyed with the user's auth key: it changes whenever the
     * password (or the auth key) does, and reveals nothing about either
     */
    protected function passwordFingerprint(User $user)
    {
        return hash_hmac('sha256', (string) $user->password_hash, (string) $user->auth_key);
    }

    /**
     * @return User|null the user whose password was verified in this session less than
     * {@see $twoFactorPendingLoginLifetime} seconds ago, whose password has not changed since and who still has two
     * factor authentication enabled, null otherwise. Any other pending login (expired, malformed, stored by an older
     * release that also held the password, or for a password changed in between) is removed from the session.
     */
    protected function findPendingTwoFactorUser()
    {
        $session = Yii::$app->session;
        $credentials = $session->get(self::PENDING_TWO_FACTOR_LOGIN);
        if (!is_array($credentials)
            || empty($credentials['user_id'])
            || !isset($credentials['login'], $credentials['verified_at'], $credentials['password_fingerprint'])
            || isset($credentials['pwd'])
            || (int) $credentials['verified_at'] < time() - $this->twoFactorPendingLoginLifetime
        ) {
            if ($credentials !== null) {
                $session->remove(self::PENDING_TWO_FACTOR_LOGIN);
            }

            return null;
        }

        $userModel = $this->getClassMap()->get(User::class);
        /** @var User|null $user */
        $user = $userModel::findOne(['id' => $credentials['user_id']]);
        if ($user === null
            || !$user->auth_tf_enabled
            || !hash_equals($this->passwordFingerprint($user), (string) $credentials['password_fingerprint'])
        ) {
            $session->remove(self::PENDING_TWO_FACTOR_LOGIN);

            return null;
        }

        return $user;
    }

    /**
     * Spends the e-mail / SMS code pending for the user, once they have signed in with it.
     *
     * @param User $user
     */
    protected function clearTwoFactorCode(User $user)
    {
        $class = ArrayHelper::getValue($this->module->twoFactorAuthenticationValidators, $user->auth_tf_type . '.class');
        if ($class === null) {
            return;
        }
        $validator = $this->make($class, [$user, null, $this->module->twoFactorAuthenticationCycles]);
        if (method_exists($validator, 'clearCode')) {
            $validator->clearCode();
        }
    }

    public function actionLogout()
    {
        $event = $this->make(UserEvent::class, [Yii::$app->getUser()->getIdentity()]);

        $this->trigger(UserEvent::EVENT_BEFORE_LOGOUT, $event);

        if (Yii::$app->getUser()->logout()) {
            $this->trigger(UserEvent::EVENT_AFTER_LOGOUT, $event);
        }

        return $this->goHome();
    }

    public function authenticate(AuthClientInterface $client)
    {
        $this->make(SocialNetworkAuthenticateService::class, [$this, $this->action, $client])->run();
    }

    public function connect(AuthClientInterface $client)
    {
        if (Yii::$app->user->isGuest) {
            Yii::$app->session->setFlash('danger', Yii::t('usuario', 'Something went wrong'));

            return;
        }

        $this->make(SocialNetworkAccountConnectService::class, [$this, $client])->run();
    }
}
