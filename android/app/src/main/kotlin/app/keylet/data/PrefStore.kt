package app.keylet.data

import android.content.SharedPreferences

/** The few key-value operations settings need; lets settings be tested without Android. */
interface PrefStore {
    fun getInt(key: String): Int?
    fun getLong(key: String): Long?
    fun getString(key: String): String?
    fun putInt(key: String, value: Int)
    fun putLong(key: String, value: Long)
    fun putString(key: String, value: String)
    fun remove(key: String)
}

class SharedPrefsStore(private val prefs: SharedPreferences) : PrefStore {
    override fun getInt(key: String): Int? = if (prefs.contains(key)) prefs.getInt(key, 0) else null
    override fun getLong(key: String): Long? = if (prefs.contains(key)) prefs.getLong(key, 0) else null
    override fun getString(key: String): String? = prefs.getString(key, null)
    override fun putInt(key: String, value: Int) = prefs.edit().putInt(key, value).apply()
    override fun putLong(key: String, value: Long) = prefs.edit().putLong(key, value).apply()
    override fun putString(key: String, value: String) = prefs.edit().putString(key, value).apply()
    override fun remove(key: String) = prefs.edit().remove(key).apply()
}

class InMemoryPrefStore : PrefStore {
    private val map = mutableMapOf<String, Any>()
    override fun getInt(key: String) = map[key] as? Int
    override fun getLong(key: String) = map[key] as? Long
    override fun getString(key: String) = map[key] as? String
    override fun putInt(key: String, value: Int) { map[key] = value }
    override fun putLong(key: String, value: Long) { map[key] = value }
    override fun putString(key: String, value: String) { map[key] = value }
    override fun remove(key: String) { map.remove(key) }
}
