<?php

use Codeception\Test\Unit;
use Da\User\AuthClient\Microsoft365;
use yii\authclient\OAuthToken;
use yii\web\HttpException;

class Microsoft365Test extends Unit
{
    const TENANT = '11111111-2222-3333-4444-555555555555';
    const CLIENT_ID = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';

    public function testWithoutTenantTheEndpointsDependOnTheAudienceAsBefore()
    {
        $client = new Microsoft365(['clientId' => self::CLIENT_ID, 'signInAudience' => Microsoft365::ACCOUNT_TYPE_SINGLETENANT]);

        $this->assertSame('https://login.microsoftonline.com/organizations/oauth2/v2.0/authorize', $client->authUrl);
        $this->assertSame('https://login.microsoftonline.com/organizations/oauth2/v2.0/token', $client->tokenUrl);
    }

    public function testTheTenantSelectsItsOwnEndpoints()
    {
        $client = $this->client();

        $this->assertSame('https://login.microsoftonline.com/' . self::TENANT . '/oauth2/v2.0/authorize', $client->authUrl);
        $this->assertSame('https://login.microsoftonline.com/' . self::TENANT . '/oauth2/v2.0/token', $client->tokenUrl);
    }

    public function testAnIdTokenOfTheTenantAndAppIsAccepted()
    {
        $this->client()->check(self::jwt(['tid' => self::TENANT, 'aud' => self::CLIENT_ID]));
        $this->assertTrue(true);
    }

    public function testAnIdTokenOfAnotherTenantIsRefused()
    {
        $this->expectException(HttpException::class);
        $this->client()->check(self::jwt(['tid' => 'another-tenant', 'aud' => self::CLIENT_ID]));
    }

    public function testAnIdTokenOfAnotherAppIsRefused()
    {
        $this->expectException(HttpException::class);
        $this->client()->check(self::jwt(['tid' => self::TENANT, 'aud' => 'another-app']));
    }

    public function testAMissingIdTokenIsRefused()
    {
        $this->expectException(HttpException::class);
        $this->client()->check(null);
    }

    public function testGroupsComeFromTheIdToken()
    {
        $client = $this->clientWithIdToken(['groups' => ['g1', 'g2']]);

        $this->assertSame(['g1', 'g2'], $client->getGroups());
    }

    public function testNoGroupsClaimMeansNoGroups()
    {
        $this->assertSame([], $this->clientWithIdToken(['tid' => self::TENANT])->getGroups());
    }

    public function testAnOverageMeansTheGroupsCannotBeTold()
    {
        $client = $this->clientWithIdToken(['_claim_names' => ['groups' => 'src1'], '_claim_sources' => ['src1' => []]]);

        $this->assertNull($client->getGroups());
        $this->assertNull($this->clientWithIdToken(['hasgroups' => true])->getGroups());
    }

    public function testWithoutIdTokenTheGroupsCannotBeTold()
    {
        $client = $this->client();
        $client->setAccessToken(new OAuthToken(['params' => ['access_token' => 'x']]));

        $this->assertNull($client->getGroups());
    }

    public function testTheEmailFallsBackToTheUserPrincipalName()
    {
        $client = $this->client();
        $client->setUserAttributes(['id' => 'oid', 'mail' => null, 'userPrincipalName' => 'someone@example.com']);
        $this->assertSame('someone@example.com', $client->getEmail());

        $client->setUserAttributes(['id' => 'oid', 'mail' => 'Some.One@example.com', 'userPrincipalName' => 'x@example.com']);
        $this->assertSame('Some.One@example.com', $client->getEmail());

        $client->setUserAttributes(['id' => 'oid']);
        $this->assertNull($client->getEmail());
        $this->assertNull($client->getUsername());
    }

    public function testMalformedTokensDecodeToNoClaims()
    {
        $this->assertSame([], Microsoft365::decodeJwtPayload('not-a-jwt'));
        $this->assertSame([], Microsoft365::decodeJwtPayload('a.!!!.c'));
        $this->assertSame(['tid' => 't'], Microsoft365::decodeJwtPayload(self::jwt(['tid' => 't'])));
    }

    private function client()
    {
        return new TestableMicrosoft365([
            'clientId' => self::CLIENT_ID,
            'signInAudience' => Microsoft365::ACCOUNT_TYPE_SINGLETENANT,
            'tenant' => self::TENANT,
        ]);
    }

    private function clientWithIdToken(array $claims)
    {
        $client = $this->client();
        $client->setAccessToken(new OAuthToken(['params' => ['access_token' => 'x', 'id_token' => self::jwt($claims)]]));

        return $client;
    }

    private static function jwt(array $claims)
    {
        $encode = function (array $data) {
            return rtrim(strtr(base64_encode(json_encode($data)), '+/', '-_'), '=');
        };

        return $encode(['alg' => 'none', 'typ' => 'JWT']) . '.' . $encode($claims) . '.signature';
    }
}

/**
 * Exposes the ID token check; keeps tokens in memory instead of the session.
 */
class TestableMicrosoft365 extends Microsoft365
{
    private $token;

    public function check($idToken)
    {
        $this->checkIdToken($idToken);
    }

    public function setAccessToken($token)
    {
        $this->token = $token;
    }

    public function getAccessToken()
    {
        return $this->token;
    }
}
