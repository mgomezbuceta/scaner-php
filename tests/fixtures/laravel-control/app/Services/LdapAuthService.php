<?php
class LdapAuthService
{
    public function authenticate($username, $password)
    {
        $testUsers = ['AAA', 'BBB'];
        if (in_array($username, $testUsers)) {
            return ['state' => 'SUCCESS', 'test_mode' => true];
        }
    }
    public function searchDirectory($username)
    {
        $this->ldapPort = config('services.ldap.port');
        $ldap = ldap_connect('ldap.example.test', intval($this->ldapPort));
        $searchFilter = "(&(objectClass=organizationalPerson)(uid={$username}))";
        return ldap_search($ldap, 'dc=example,dc=test', $searchFilter);
    }
    public function searchEscaped($username)
    {
        $ldap = ldap_connect('ldap.example.test', 636);
        $escapedUsername = ldap_escape($username, '', LDAP_ESCAPE_FILTER);
        $searchFilter = "(&(objectClass=organizationalPerson)(uid={$escapedUsername}))";
        return ldap_search($ldap, 'dc=example,dc=test', $searchFilter);
    }

    public function generatePin(): string
    {
        $pin = '';
        $pin .= mt_rand(0, 9);
        return $pin;
    }
}
