package app.keylet.autofill

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.content.IntentSender
import android.os.Build
import android.service.autofill.Dataset
import android.service.autofill.FillResponse
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import app.keylet.AppModel
import app.keylet.R
import app.keylet.core.ffi.ItemSummary
import app.keylet.core.ffi.LoginRecord
import java.util.concurrent.atomic.AtomicInteger

/** A ViewNode seen through [FieldNode]. */
internal class AssistFieldNode(private val node: AssistStructure.ViewNode) : FieldNode<AutofillId> {
    override val id: AutofillId? get() = node.autofillId
    override val children: List<FieldNode<AutofillId>> by lazy { (0 until node.childCount).map { AssistFieldNode(node.getChildAt(it)) } }
    override val isText: Boolean get() = node.autofillType == View.AUTOFILL_TYPE_TEXT
    override val isVisible: Boolean get() = node.visibility == View.VISIBLE
    override val autofillHints: List<String> get() = node.autofillHints?.toList().orEmpty()
    override val inputType: Int get() = node.inputType
    override val isHtmlInput: Boolean get() = node.htmlInfo?.tag.equals("input", ignoreCase = true)
    override val htmlAttributes: Map<String, String> by lazy {
        val out = HashMap<String, String>()
        node.htmlInfo?.attributes?.forEach { out[it.first.lowercase()] = it.second.lowercase() }
        out
    }
    override val idEntry: String? get() = node.idEntry
    override val hint: String? get() = node.hint?.toString()
    override val webDomain: String? get() = node.webDomain
}

/** What a fill request is about: the fields to fill and who is asking. */
class FillTarget(val fields: ParsedFields<AutofillId>, val target: Target)

/**
 * Turns screens into fill responses (ADR 0004 section 8). Locked vault: only an "Unlock Keylet" entry, no titles or
 * usernames. Unlocked: one dataset per matching login (title and username shown, never the password) plus
 * "Pick a login...". Inline suggestions are not offered yet.
 */
class AutofillEngine(
    private val context: Context,
    private val model: AppModel,
    private val verifier: BrowserVerifier,
) {
    private val matcher = CredentialMatcher(object : CredentialSource {
        override suspend fun candidates(host: String): List<ItemSummary> = model.matchesForHost(host)
        override suspend fun login(id: String): LoginRecord? = model.login(id)
    })

    /** Null when the screen has no password field, or is Keylet's own. */
    fun analyse(structure: AssistStructure): FillTarget? = analyse(context.packageName, structure, verifier)

    /** Null when there is nothing to offer (no vault, or still starting). */
    suspend fun response(t: FillTarget): FillResponse? = when (model.phase.value) {
        AppModel.Phase.Locked -> locked(t)
        AppModel.Phase.Unlocked -> unlocked(t)
        else -> null
    }

    private fun locked(t: FillTarget): FillResponse {
        val sender = PendingIntent.getActivity(
            context, requestCodes.incrementAndGet(), Intent(context, AutofillAuthActivity::class.java),
            PendingIntent.FLAG_CANCEL_CURRENT or mutableFlag(),
        ).intentSender
        return FillResponse.Builder()
            .setAuthentication(t.fields.ids.toTypedArray(), sender, presentation(context.getString(R.string.autofill_unlock), null))
            .build()
    }

    private suspend fun unlocked(t: FillTarget): FillResponse {
        model.noteActivity()
        val builder = FillResponse.Builder()
        for (login in matcher.match(t.target).take(MAX_DATASETS)) builder.addDataset(dataset(t.fields, login))
        builder.addDataset(pickDataset(t))
        return builder.build()
    }

    private fun dataset(fields: ParsedFields<AutofillId>, login: LoginRecord): Dataset {
        val title = login.title.ifEmpty { login.username }
        val b = Dataset.Builder(presentation(title, login.username.takeIf { it.isNotEmpty() && it != title }))
        if (fields.username != null && login.username.isNotEmpty()) b.setValue(fields.username, AutofillValue.forText(login.username))
        b.setValue(fields.password, AutofillValue.forText(login.password))
        return b.build()
    }

    private fun pickDataset(t: FillTarget): Dataset {
        val intent = Intent(context, AutofillPickActivity::class.java)
        val sender: IntentSender = PendingIntent.getActivity(
            context, requestCodes.incrementAndGet(), intent, PendingIntent.FLAG_CANCEL_CURRENT or mutableFlag(),
        ).intentSender
        val b = Dataset.Builder(presentation(context.getString(R.string.autofill_pick), null))
        // Values stay null until the user picks: the activity result carries the real dataset.
        for (id in t.fields.ids) b.setValue(id, null)
        b.setAuthentication(sender)
        return b.build()
    }

    private fun presentation(title: String, subtitle: String?): RemoteViews =
        RemoteViews(context.packageName, R.layout.autofill_entry).apply {
            setTextViewText(R.id.autofill_title, title)
            if (subtitle != null) setTextViewText(R.id.autofill_subtitle, subtitle)
            else setViewVisibility(R.id.autofill_subtitle, View.GONE)
        }

    companion object {
        private val requestCodes = AtomicInteger(1)

        /** The one analysis used by the service and both activities. Null: nothing to fill. */
        fun analyse(ownPackage: String, structure: AssistStructure, verifier: BrowserVerifier): FillTarget? {
            val pkg = structure.activityComponent?.packageName ?: return null
            if (pkg == ownPackage) return null
            val roots = (0 until structure.windowNodeCount).map { AssistFieldNode(structure.getWindowNodeAt(it).rootViewNode) }
            val fields = StructureParser.parse(roots) ?: return null
            val target = TargetResolver.resolve(pkg, fields.webDomain, verifier) ?: return null
            return FillTarget(fields, target)
        }
        private const val MAX_DATASETS = 5

        /** The system adds extras (the screen structure) to authentication intents, so they must be mutable. */
        private fun mutableFlag() = if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0

        /** The single dataset an authentication activity returns after a pick. */
        fun pickedDataset(context: Context, fields: ParsedFields<AutofillId>, login: LoginRecord): Dataset {
            val b = Dataset.Builder(
                RemoteViews(context.packageName, R.layout.autofill_entry).apply {
                    setTextViewText(R.id.autofill_title, login.title)
                    setViewVisibility(R.id.autofill_subtitle, View.GONE)
                },
            )
            if (fields.username != null && login.username.isNotEmpty()) b.setValue(fields.username, AutofillValue.forText(login.username))
            b.setValue(fields.password, AutofillValue.forText(login.password))
            return b.build()
        }
    }
}
