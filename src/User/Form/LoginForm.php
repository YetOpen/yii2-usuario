<?php

/*
 * This file is part of the 2amigos/yii2-usuario project.
 *
 * (c) 2amigOS! <http://2amigos.us/>
 *
 * For the full copyright and license information, please view
 * the LICENSE file that was distributed with this source code.
 */

namespace Da\User\Form;

use Da\User\Helper\SecurityHelper;
use Da\User\Model\User;
use Da\User\Query\UserQuery;
use Da\User\Service\TwoFactorAttemptLimiter;
use Da\User\Traits\ContainerAwareTrait;
use Da\User\Traits\ModuleAwareTrait;
use Da\User\Validator\TwoFactorCodeValidator;
use Da\User\Validator\TwoFactorEmailValidator;
use Da\User\Validator\TwoFactorTextMessageValidator;
use Yii;
use yii\base\InvalidParamException;
use yii\base\Model;
use yii\helpers\ArrayHelper;
use yii\web\IdentityInterface;

class LoginForm extends Model
{
    use ModuleAwareTrait;
    use ContainerAwareTrait;

    /**
     * @var string login User's email or username
     */
    public $login;
    /**
     * @var string User's password
     */
    public $password;
    /**
     * @var string User's two-factor authentication code
     */
    public $twoFactorAuthenticationCode;
    /**
     * @var bool whether to remember User's login
     */
    public $rememberMe = false;
    /**
     * @var User
     */
    protected $user;
    /**
     * @var UserQuery
     */
    protected $query;
    /**
     * @var SecurityHelper
     */
    protected $securityHelper;
    /**
     * @var bool whether the password of the user set with {@see setUser()} was already verified, at the first step
     * of a two factor login: the password is then neither required nor checked again, and the user is not looked
     * up again from `login`. Set by the caller only, never loaded from the request.
     */
    protected $passwordVerified = false;

    /**
     * @param UserQuery      $query
     * @param SecurityHelper $securityHelper
     * @param array          $config
     */
    public function __construct(UserQuery $query, SecurityHelper $securityHelper, $config = [])
    {
        $this->query = $query;
        $this->securityHelper = $securityHelper;
        parent::__construct($config);
    }

    /**
     * {@inheritdoc}
     */
    public function attributeLabels()
    {
        return [
            'login' => Yii::t('usuario', 'Login'),
            'password' => Yii::t('usuario', 'Password'),
            'rememberMe' => Yii::t('usuario', 'Remember me next time'),
            'twoFactorAuthenticationCode' => Yii::t('usuario', 'Two factor authentication code')
        ];
    }

    /**
     * {@inheritdoc}
     *
     * In the `2fa` scenario (the code step of the login) only the code comes from the
     * request: the user is the one whose password was already checked at the first step,
     * set by the caller from the session ({@see setUser()} + {@see setPasswordVerified()}),
     * and must not be replaceable by the posted data. Login and password stay active, so a
     * caller that sets them instead still gets them validated.
     */
    public function scenarios()
    {
        $scenarios = parent::scenarios();
        $scenarios['2fa'] = ['!login', '!password', '!rememberMe', 'twoFactorAuthenticationCode'];

        return $scenarios;
    }

    /**
     * {@inheritdoc}
     *
     * @throws \Da\TwoFA\Exception\InvalidSecretKeyException (only if package is being used)
     */
    public function rules()
    {
        $passwordToCheck = function () {
            return !$this->passwordVerified;
        };

        return [
            'requiredFields' => [['login', 'password'], 'required', 'when' => $passwordToCheck],
            'requiredFieldsTwoFactor' => [
                ['login', 'password', 'twoFactorAuthenticationCode'],
                'required',
                'on' => '2fa',
                'when' => $passwordToCheck,
            ],
            'requiredCodeTwoFactor' => [
                'twoFactorAuthenticationCode',
                'required',
                'on' => '2fa',
                'when' => function () {
                    return $this->passwordVerified;
                },
            ],
            'loginTrim' => ['login', 'trim'],
            'twoFactorAuthenticationCodeTrim' => ['twoFactorAuthenticationCode', 'trim'],
            'passwordValidate' => [
                'password',
                function ($attribute) {
                    if ($this->user === null ||
                        !$this->securityHelper->validatePassword($this->password, $this->user->password_hash)
                    ) {
                        $this->addError($attribute, Yii::t('usuario', 'Invalid login or password'));
                    }
                },
                'when' => $passwordToCheck,
            ],
            'twoFactorAuthenticationCodeValidate' => [
                'twoFactorAuthenticationCode',
                function ($attribute) {
                    if ($this->user === null) {
                        $this->addError($attribute, Yii::t('usuario', 'Invalid two factor authentication code'));
                    } else {
                        $module = Yii::$app->getModule('user');
                        $validators = $module->twoFactorAuthenticationValidators;
                        $type = $this->user->auth_tf_type;
                        $class = ArrayHelper::getValue($validators, $type.'.class');
                        $codeDurationTime = ArrayHelper::getValue($validators, $type.'.codeDurationTime', 300);
                        /** @var TwoFactorAttemptLimiter $limiter */
                        $limiter = $this->make(TwoFactorAttemptLimiter::class, [$this->user]);
                        if (!$limiter->beginAttempt()) {
                            $this->addError($attribute, Yii::t(
                                'usuario',
                                'Too many wrong codes. Please try again in {0} seconds.',
                                [$limiter->getRemainingLockoutTime()]
                            ));
                            return;
                        }
                        $validator = $this
                        ->make($class, [$this->user, $this->twoFactorAuthenticationCode, $this->module->twoFactorAuthenticationCycles]);
                        $success = $validator->validate();
                        if ($success) {
                            $limiter->reset();
                        } else {
                            $this->addError($attribute, $validator->getUnsuccessLoginMessage($codeDurationTime));
                        }
                    }
                }
            ],
            'confirmationValidate' => [
                'login',
                function ($attribute) {
                    if ($this->user !== null) {
                        $module = $this->getModule();
                        $confirmationRequired = $module->enableEmailConfirmation && !$module->allowUnconfirmedEmailLogin;
                        if ($confirmationRequired && !$this->user->getIsConfirmed()) {
                            $this->addError($attribute, Yii::t('usuario', 'You need to confirm your email address'));
                        }
                        if ($this->user->getIsBlocked()) {
                            $this->addError($attribute, Yii::t('usuario', 'Your account has been blocked'));
                        }
                    }
                },
            ],
            'rememberMe' => ['rememberMe', 'boolean'],
        ];
    }

    /**
     * Validates form and logs the user in.
     *
     * @throws InvalidParamException
     * @return bool                  whether the user is logged in successfully
     */
    public function login()
    {
        if ($this->validate()) {
            $duration = $this->rememberMe ? $this->module->rememberLoginLifespan : 0;

            return Yii::$app->getUser()->login($this->user, $duration);
        }

        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function beforeValidate()
    {
        if (parent::beforeValidate()) {
            // With a verified password the user is the one set by the caller, never one looked up from `login`:
            // without it the validation fails (no user), it never falls back to a lookup without a password check
            if (!$this->passwordVerified) {
                $this->user = $this->query->whereUsernameOrEmail(trim((string) $this->login))->one();
            }

            return true;
        }

        return false;
    }

    /**
     * @return User
     */
    public function getUser()
    {
        return $this->user;
    }

    /**
     * @param  IdentityInterface $user
     * @return User
     */
    public function setUser(IdentityInterface $user)
    {
        return $this->user = $user;
    }

    /**
     * Marks the password of the user set with {@see setUser()} as already verified: used at the code step of a two
     * factor login, so that the password checked at the first step never has to be kept to be checked again.
     *
     * @param bool $verified
     */
    public function setPasswordVerified($verified)
    {
        $this->passwordVerified = (bool) $verified;
    }

    /**
     * @return bool
     */
    public function getPasswordVerified()
    {
        return $this->passwordVerified;
    }
}
