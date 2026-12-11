<?php
class RolesController extends AppController
{
    public function add()
    {
        $role = $this->Roles->newEntity($this->request->getData());
        $this->Roles->save($role);
    }

    public function edit($id = null)
    {
        $role = $this->Roles->get($id);
        $role = $this->Roles->patchEntity($role, $this->request->getData());
        $this->Roles->save($role);
    }

    public function delete($id = null)
    {
        $this->Roles->delete($this->Roles->get($id));
    }
}
