// SignerInformationStore.cj — 自动翻译
// 源: org.bouncycastle.cms.SignerInformationStore
// 模块: bouncycastle::cms

use bouncycastle::util::Iterable
use std::collection

class SignerInformationStore {

    public func get(selector: SignerId): SignerInformation {
    let list: Collection = getSigners(selector)
    return (if(list.size == 0) { null } else { (list.iterator().next() as SignerInformation) })
    }

    public func size(): Int64 {
    return all.size
    }

    public func getSigners(): Collection<SignerInformation> {
    return Array(all)
    }

    public func iterator(): Iterator<SignerInformation> {
    return getSigners().iterator()
    }

}