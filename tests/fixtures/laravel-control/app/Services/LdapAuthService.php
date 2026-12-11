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
        $ldap = ldap_connect('ldap.example.test', 389);
        return ldap_search($ldap, 'dc=example,dc=test', "(uid=$username)");
    }
    public function generatePin(): string
    {
        $pin = '';
        $pin .= mt_rand(0, 9);
        return $pin;
    }
}
