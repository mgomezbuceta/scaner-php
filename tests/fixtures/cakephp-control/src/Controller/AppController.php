<?php
class AppController extends Controller
{
    public function removeDirectory($path)
    {
        foreach (glob($path . '/*') as $file) {
            is_dir($file) ? $this->removeDirectory($file) : unlink($file);
        }
        rmdir($path);
    }
}
