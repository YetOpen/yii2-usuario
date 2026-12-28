Clean Code
==========

We have added some development tools for you to contribute to the library with clean code: 

- **PHP mess detector**: Takes a given PHP source code base and look for several potential problems within that source.
- **PHP code sniffer**: Tokenizes PHP, Javascript and CSS files and detectes violations of a defined set of coding 
    standards.
- **PHP code fixer**: Analyzes some PHP source code and tries to fix coding standards issues. 
- **Tests**: Well, everybody knows why tests exists. 

Using PHP mess detector
-----------------------

PHP mess detector takes a given PHP source code base and look for several potential problems within that source. The 
following is a sample usage with all options available: 

```bash
./vendor/bin/phpmd ./src text codesize,unusedcode,naming,design,controversial,cleancode
```

For further information, please visit [PHP mess detector documentation](https://phpmd.org/)

Using PHP code sniffer 
----------------------

Global settings file: `phpcs.xml.dist` (added into Git)  
Local settings file (you can add it locally): `phpcs.xml` (ignored by Git)

- Run checking by `PHP_CodeSniffer`: `./vendor/bin/phpcs`  
- Show check report in patch form: `./vendor/bin/phpcs --report=diff`  
- Automatically fix all fixable issues: `./vendor/bin/phpcbf`

For further information, please visit [squizlabs/PHP_CodeSniffer](https://github.com/squizlabs/PHP_CodeSniffer)

Using PHP code fixer 
--------------------

Global settings file: `.php_cs.dist` (added into Git)  
Local settings file (you can add it locally): `.php_cs` (ignored by Git)

- Run checking by `PHP-CS-Fixer`: `./vendor/bin/php-cs-fixer --config=.php_cs.dist fix ./src  --dry-run`  
- Automatically fix all fixable issues: ` ./vendor/bin/php-cs-fixer --config=.php_cs.dist fix ./src`

For further information, please visit [FriendsOfPHP/PHP-CS-Fixer](https://github.com/FriendsOfPHP/PHP-CS-Fixer)

Running Tests
-------------

We are using `Codeception` for testing the module. To run tests do the following: 

- Use PHP 7.4 or later with the `intl`, `gd` and `imagick` extensions (the two factor authentication tests render
  the QR code with imagick).
- Run `composer install`. No `composer.lock` is committed: Composer installs the dependencies for your PHP version
  (Codeception 4 on PHP 7.4, Codeception 5 on PHP 8).
- Create a `yii2-usuario-test` database. 
- Add database access configuration in `tests/_app/config/db.php` (or create `db.local.php` in the same directory) and `codeception.dist.yml`.
- Run `php tests/_app/yii.php migrate/up --interactive=0 --migrationPath=@yii/rbac/migrations`
- Run `./vendor/bin/codecept build`
- Run `./vendor/bin/codecept run`
- Run `./vendor/bin/phpstan analyse`

The GitHub workflow (`.github/workflows/php.yml`) runs the same steps on every supported PHP version.

The `Db` module loads the test database from `tests/_data/schema.sql`, which is written by hand, not generated from
the migrations: a migration that adds a table or a column must add it to that file too, or the tests that reach it
fail with "Base table or view not found" / "Unknown column".

The two factor authentication tests send their SMS through `tests/_support/FakeSmsSender.php` (`FakeSmsSender::install()`),
read the e-mail code from the sent message and compute the authenticator app code with `Da\TwoFA\Manager`. The REST
API tests stop where an access token is issued: the module's `User::getAccessToken()` is not implemented, it belongs
to the application.

We still need to add `unit` tests to the module. Feel free to add your tests to it as long as it makes use of 
`Codeception`. 

© [2amigos](http://www.2amigos.us/) 2013-2019
