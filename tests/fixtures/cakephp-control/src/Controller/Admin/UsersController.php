<?php
class UsersController extends AppController
{
    public function edit($id = null)
    {
        $loggedIn = $this->Auth->user();
        if ($loggedIn['role_id'] != 1 && $id != $loggedIn['id']) {
            throw new ForbiddenException();
        }
        $user = $this->Users->get($id);
        $user_data = $this->request->getData();
        $user = $this->Users->patchEntity($user, $user_data);
        $this->Users->save($user);
    }
}
