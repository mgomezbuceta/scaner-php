<?php
class UsersController extends AppController
{
    public function beforeFilter($event)
    {
        $actions = ['login', 'delete', 'validarSolicitud', 'getFichajesUsuario', 'setActiveUser'];
        $this->Auth->allow($actions);
    }

    public function delete($id = null)
    {
        $this->Users->delete($this->Users->get($id));
    }

    public function validarSolicitud()
    {
        $solicitud = $this->Solicitudes->get($this->request->getData('id'));
        $solicitud->estado_validacion = 2;
        $this->Solicitudes->save($solicitud);
    }

    public function getFichajesUsuario($userId)
    {
        if (!$this->Auth->user()) {
            return null;
        }
        return $this->Fichajes->find()->where(['user_id' => $userId])->all();
    }

    public function setActiveUser()
    {
        if (empty($this->loggedIn) || $this->loggedIn->role_id != 1) {
            return;
        }
        $this->Users->updateAll(['activo' => 1], ['id' => $this->request->getData('id')]);
    }
}
