<?php
class WebController
{
    public function addRegistry(Request $request)
    {
        $request->validate(['pin' => 'required|string|size:4']);
        $user = User::where('pin', $request->pin)->first();
    }
    public function getLastRegistry(Request $request)
    {
        $request->validate(['pin' => 'required|string|size:4']);
        $user = User::where('pin', $request->pin)->first();
    }
}
