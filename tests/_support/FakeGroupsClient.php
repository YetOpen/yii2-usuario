<?php

use Da\User\Contracts\AuthClientGroupsInterface;
use Da\User\Contracts\AuthClientInterface;
use yii\authclient\BaseClient;

/**
 * Social network client for the tests: no round trip to a provider, the account and its groups are properties.
 */
class FakeGroupsClient extends BaseClient implements AuthClientInterface, AuthClientGroupsInterface
{
    /** @var string */
    public $accountId = 'fake-account-1';
    /** @var string|null */
    public $accountEmail;
    /** @var string[]|null null = the groups cannot be read */
    public $groups = [];

    public function getEmail()
    {
        return $this->accountEmail;
    }

    public function getUserName()
    {
        return $this->accountEmail;
    }

    public function getUserId()
    {
        return $this->accountId;
    }

    public function getGroups()
    {
        return $this->groups;
    }

    protected function initUserAttributes()
    {
        return ['id' => $this->accountId, 'email' => $this->accountEmail];
    }

    protected function defaultName()
    {
        return 'fake';
    }

    protected function defaultTitle()
    {
        return 'Fake';
    }
}
