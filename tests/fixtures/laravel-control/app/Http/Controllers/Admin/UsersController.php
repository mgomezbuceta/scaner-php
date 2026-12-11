<?php
class UsersController
{
    public function update(Request $request, $id)
    {
        $validated = $request->validate(['role_id' => 'required|exists:roles,id']);
        $user = User::findOrFail($id);
        $user->update($validated);
    }
}
