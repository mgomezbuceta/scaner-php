<?php
class ActividadController extends AppController
{
    public function worked($userId = null)
    {
        if ($this->Auth->user('id') != $userId) {
            return;
        }
        if ($this->request->is('post')) {
            $filtrado = $this->request->getData();
            $conditions['user_id'] = $filtrado['user_id'];
        }
    }
}
