<?php

namespace tests\_fixtures;

use Da\User\Model\User;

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
        return static::findOne(['id' => (int)substr($token, strlen('token-'))]);
    }

    public function getAccessToken()
    {
        return 'token-' . $this->id;
    }
}
