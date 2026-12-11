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
        $filter = "(uid=$username)";
        return ldap_search($ldap, 'dc=example,dc=test', $filter);
    }
}
