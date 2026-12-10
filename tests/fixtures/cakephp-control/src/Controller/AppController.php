<?php
class AppController extends Controller
{
    public function initialize(): void
    {
        parent::initialize();
        $this->loadComponent('Auth', [
            'loginAction' => ['controller' => 'Users', 'action' => 'login'],
        ]);
    }

    public function isAuthorized($user)
    {
        return true;
    }

    public function removeDirectory($path)
    {
        foreach (glob($path . '/*') as $file) {
            is_dir($file) ? $this->removeDirectory($file) : unlink($file);
        }
        rmdir($path);
    }
}
