package app.keylet.policy

import app.keylet.core.ffi.ItemSummary
import java.text.Collator

/** Display order for the item list: favourites first, then by title. */
object ItemOrder {
    private val collator: Collator = Collator.getInstance().apply { strength = Collator.SECONDARY }

    fun display(items: List<ItemSummary>): List<ItemSummary> =
        items.sortedWith { a, b ->
            if (a.favorite != b.favorite) if (a.favorite) -1 else 1
            else collator.compare(a.title, b.title)
        }
}
