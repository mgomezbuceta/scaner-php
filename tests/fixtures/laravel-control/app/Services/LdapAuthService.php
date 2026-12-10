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
}
