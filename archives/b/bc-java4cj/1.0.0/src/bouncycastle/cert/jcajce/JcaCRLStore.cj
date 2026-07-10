// JcaCRLStore.cj — 自动翻译
// 源: org.bouncycastle.cert.jcajce.JcaCRLStore
// 模块: bouncycastle::cert::jcajce

use bouncycastle::cert::X509CRLHolder
use bouncycastle::util::CollectionStore
use std::collection
use std::io
use std::security

class will {

    static public func convertCRLs(collection: Collection): Collection {
    let list: Array = new ArrayList(collection.size)
    var it = collection.iterator()
    while (it.hasNext()) {
        if (crl instanceof X509CRL)            {
                try
                {
                    list.append(new X509CRLHolder(((X509CRL)crl).getEncoded()));
                }
                catch (IOException e)
                {
                    throw new CRLException("cannot read encoding: " + e.getMessage()) {
            ;
                    
                }
        }
        else            {
                list.append((X509CRLHolder)crl);
            }
        )        {
            Object crl = it.next(
    }
    return list
    }

}