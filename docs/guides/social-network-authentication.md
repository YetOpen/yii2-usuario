Social Network Authentication
=============================

If you wish to add user registration and login throughout social networks the first thing you need to do is to add the 
official [Yii's auth client extension](https://github.com/yiisoft/yii2-authclient) to your application. The preferred 
way to install is through [composer](http://getcomposer.org/download/).

Either run

```
composer require --prefer-dist yiisoft/yii2-authclient
```

or add

```json
"yiisoft/yii2-authclient": "~2.1.0"
```

to the `require` section of your composer.json.

After you need to configure the `authClientCollection::clients` on your Application `components` section: 

```php 
// ... 
'components' => [
    // ...
    'authClientCollection' => [
        'class' => 'yii\authclient\Collection',
        'clients' => [
            'facebook' => [
                'class' => 'Da\User\AuthClient\Facebook',
                'clientId' => 'facebook_client_id',
                'clientSecret' => 'facebook_client_secret'
            ]
        ]
    ]
]
```

We have override the clients that come with Yii official's auth extension so to provide them with a signature that 
would help us access the email and username with ease. 

The following is the list of clients supported by the module: 

- **Facebook** - `Da\User\AuthClient\Facebook`
- **Github** - `Da\User\AuthClient\Github`
- **Google** - `Da\User\AuthClient\Google`
- **Keycloak** - `Da\User\AuthClient\Keycloak`
- **LinkedIn** - `Da\User\AuthClient\LinkedIn`
- **Microsoft 365 / Entra ID** - `Da\User\AuthClient\Microsoft365`
- **Twitter** - `Da\User\AuthClient\Twitter`
- **VKontakte** - `Da\User\AuthClient\VKontakte`
- **Yandex** - `Da\User\AuthClient\Yandex`

For further information about how to configure the clients, please visit the 
[Official Yii Auth Client Extension documentation](https://github.com/yiisoft/yii2-authclient/blob/master/docs/guide/installation.md).

Roles from the provider's groups
--------------------------------

With Microsoft Entra ID (or any client implementing `Da\User\Contracts\AuthClientGroupsInterface`) the roles of a
user can follow its groups, and the people of some groups can be created at their first login, without a
registration form:

```php
'authClientCollection' => [
    'class' => 'yii\authclient\Collection',
    'clients' => [
        'microsoft365' => [
            'class' => 'Da\User\AuthClient\Microsoft365',
            'clientId' => '<application (client) id>',
            'clientSecret' => '<client secret value>',
            'signInAudience' => 'AzureADMyOrg',
            'tenant' => '<directory (tenant) id>',
        ],
    ],
],
'modules' => [
    'user' => [
        'class' => Da\User\Module::class,
        'enableSocialNetworkRegistration' => false,
        'socialNetworkLinkByEmail' => true,      // existing users are linked by e-mail at their first login
        'socialNetworkCreateByGroup' => true,    // people of mapped groups are created
        'socialNetworkGroupRoles' => [
            'microsoft365' => [
                '<admins group object id>' => ['admin'],
                '<back office group object id>' => ['backoffice'],
            ],
        ],
    ],
],
```

In the app registration on Entra, add the `groups` claim to the ID token (Token configuration > Add groups claim,
Group ID), preferably limited to "Groups assigned to the application", and assign the groups to the enterprise
application. Without the claim nobody is created and the mapped roles are revoked at the next login. See
[configuration options](../install/configuration-options.md) and
[social network auth events](../events/social-network-auth-events.md).


© [2amigos](http://www.2amigos.us/) 2013-2019
