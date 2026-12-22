package app.keylet.devclient

import android.app.Activity
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.TextView

/** A fake login form for exercising Keylet's autofill. Never echoes the password. */
class LoginActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_login)
        val username = findViewById<EditText>(R.id.username)
        val result = findViewById<TextView>(R.id.result)
        findViewById<Button>(R.id.sign_in).setOnClickListener {
            result.text = getString(R.string.signed_in_as, username.text.toString())
        }
    }
}
