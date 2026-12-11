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
}
