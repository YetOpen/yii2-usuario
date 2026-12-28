<?php

/*
 * This file is part of the 2amigos/yii2-usuario project.
 *
 * (c) 2amigOS! <http://2amigos.us/>
 *
 * For the full copyright and license information, please view
 * the LICENSE file that was distributed with this source code.
 */

namespace Da\User\Service;

use Da\User\Model\User;
use Da\User\Module;
use Yii;

/**
 * Limits the wrong passwords a signed-in user can enter where the REST settings API asks for the
 * current password again: after Module::$currentPasswordMaxAttempts wrong ones, no password is
 * checked for that user until Module::$currentPasswordLockoutTime seconds have passed since the
 * last one that was checked.
 *
 * Counted apart from the two factor codes, so that neither limit locks or clears the other. The
 * login is not affected.
 */
class PasswordAttemptLimiter extends TwoFactorAttemptLimiter
{
    protected $attemptsColumn = 'password_failed_attempts';
    protected $lastFailedAtColumn = 'password_last_failed_at';

    /**
     * @param User $user
     */
    public function __construct(User $user)
    {
        parent::__construct($user);
        /** @var Module $module */
        $module = Yii::$app->getModule('user');
        $this->maxAttempts = (int) $module->currentPasswordMaxAttempts;
        $this->lockoutTime = (int) $module->currentPasswordLockoutTime;
    }
}
