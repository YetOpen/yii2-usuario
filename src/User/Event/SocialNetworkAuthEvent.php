<?php

/*
 * This file is part of the 2amigos/yii2-usuario project.
 *
 * (c) 2amigOS! <http://2amigos.us/>
 *
 * For the full copyright and license information, please view
 * the LICENSE file that was distributed with this source code.
 */

namespace Da\User\Event;

use Da\User\Model\SocialNetworkAccount;
use yii\authclient\ClientInterface;
use yii\base\Event;

/**
 * @property-read SocialNetworkAccount $account
 * @property-read ClientInterface $client
 */
class SocialNetworkAuthEvent extends Event
{
    const EVENT_BEFORE_AUTHENTICATE = 'beforeAuthenticate';
    const EVENT_AFTER_AUTHENTICATE = 'afterAuthenticate';
    const EVENT_BEFORE_CONNECT = 'beforeConnect';
    const EVENT_AFTER_CONNECT = 'afterConnect';
    /**
     * Triggered after a user has been created from its groups (module option `socialNetworkCreateByGroup`), inside
     * the login transaction: `$account->user` is the new user.
     */
    const EVENT_AFTER_CREATE_USER = 'afterCreateUser';
    /**
     * Triggered after the roles of the user have been aligned with its groups (module option
     * `socialNetworkGroupRoles`), inside the login transaction, also when nothing changed: see
     * {@see $rolesBefore} and {@see $rolesAfter}.
     */
    const EVENT_AFTER_ROLE_SYNC = 'afterRoleSync';

    /**
     * @var bool set it to false in a handler of {@see EVENT_BEFORE_AUTHENTICATE}, {@see EVENT_AFTER_CREATE_USER} or
     *           {@see EVENT_AFTER_ROLE_SYNC} to refuse the login: everything the login wrote (linked account, created
     *           user, roles) is rolled back. The handler sets its own flash message.
     */
    public $isValid = true;
    /**
     * @var string[] for {@see EVENT_AFTER_ROLE_SYNC}: role names of the user before the alignment, sorted
     */
    public $rolesBefore = [];
    /**
     * @var string[] for {@see EVENT_AFTER_ROLE_SYNC}: role names of the user after the alignment, sorted
     */
    public $rolesAfter = [];

    protected $client;
    protected $account;

    public function __construct(SocialNetworkAccount $account, ClientInterface $client, $config = [])
    {
        $this->account = $account;
        $this->client = $client;

        parent::__construct($config);
    }

    public function getClient()
    {
        return $this->client;
    }

    public function getAccount()
    {
        return $this->account;
    }
}
