<?php

namespace tests\_fixtures;

use Da\User\Model\ImpersonationLog;
use Da\User\Model\User;
use Da\User\Service\ImpersonationService;
use Yii;

/**
 * User model of the test application: implements the access token, which the module leaves to the
 * application, in a form the tests can recognise.
 */
class ApiUser extends User
{
    /** The forms keep the field names the other tests fill in. */
    public function formName()
    {
        return 'User';
    }

    public static function findIdentityByAccessToken($token, $type = null)
    {
        $parts = explode('-', $token);
        $user = static::findOne(['id' => (int)$parts[1]]);
        if ($user !== null && isset($parts[2])
            && !Yii::createObject(ImpersonationService::class)->isActive($parts[2], $user)
        ) {
            return null;
        }

        return $user;
    }

    public function getAccessToken()
    {
        return 'token-' . $this->id;
    }

    public function getImpersonationToken(User $impersonator, ImpersonationLog $log)
    {
        return $this->getAccessToken() . '-' . $log->id;
    }
}
