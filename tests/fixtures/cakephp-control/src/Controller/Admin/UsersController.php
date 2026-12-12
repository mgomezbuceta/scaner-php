<?php
class UsersController extends AppController
{
    public function edit($id = null)
    {
        $loggedIn = $this->Auth->user();
        $user = $this->Users->get($id);
        if ($loggedIn['role_id'] != 1 && $user->id != $loggedIn['id']) {
            throw new ForbiddenException();
        }
        $user_data = $this->request->getData();
        $user = $this->Users->patchEntity($user, $user_data);
        $this->Users->save($user);
    }
    public function ldapLogin()
    {
        $bypass = env('LDAP_BYPASS_USERS');
        $user = $this->Auth->identify();
        $this->Auth->setUser($user);
    }
    public function ldapLoginBypass($user)
    {
        $bypass = env('LDAP_BYPASS_USERS');
        if ($bypass && $user['username'] === 'TEST_USER') {
            $this->Auth->setUser($user);
        }
    }

    public function ldapLoginValidated($user)
    {
        $user = $this->Auth->identify();
        $bypass = env('LDAP_BYPASS_USERS');
        if ($bypass && $user) {
            $this->Auth->setUser($user);
        }
    }

    public function ldapAuthenticate($LDAPUser, $LDAPUserPassword)
    {
        $LDAPHost = env('LDAP_HOST');
        $LDAPPort = env('LDAP_PORT');
        $LDAPdn = env('LDAP_DN');
        $cnx = ldap_connect($LDAPHost, intval($LDAPPort));
        $ldapbind = ldap_bind($cnx, $LDAPUser, $LDAPUserPassword);
        $search_filter = "(&(ObjectClass=organizationalPerson)(sAMAccountName={$LDAPUser}))";
        return ldap_search($cnx, $LDAPdn, $search_filter);
    }

}
