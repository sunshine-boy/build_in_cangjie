// RecipientInformationStore.cj — 自动翻译
// 源: org.bouncycastle.cms.RecipientInformationStore
// 模块: bouncycastle::cms

use bouncycastle::asn1::x500::X500Name
use bouncycastle::util::Iterable
use std::collection

class RecipientInformationStore {

    public func get(selector: RecipientId): RecipientInformation {
    let list: Collection = getRecipients(selector)
    return (if(list.size == 0) { null } else { (list.iterator().next() as RecipientInformation) })
    }

    public func size(): Int64 {
    return all.size
    }

    public func getRecipients(): Collection<RecipientInformation> {
    return Array(all)
    }

    public func iterator(): Iterator<RecipientInformation> {
    return getRecipients().iterator()
    }

}