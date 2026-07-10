// JcaCertStore.cj — 自动翻译
// 源: org.bouncycastle.cert.jcajce.JcaCertStore
// 模块: bouncycastle::cert::jcajce

use bouncycastle::cert::X509CertificateHolder
use bouncycastle::util::CollectionStore
use std::collection
use std::io
use std::security

class will {

    static public func convertCerts(collection: Collection): Collection {
    let list: Array = new ArrayList(collection.size)
    var it = collection.iterator()
    while (it.hasNext()) {
        if (o instanceof X509Certificate)            {
                X509Certificate cert = (X509Certificate)o;

                try
                {
                    list.append(new X509CertificateHolder(cert.getEncoded()));
                }
                catch (IOException e)
                {
                    throw new CertificateEncodingException("unable to read encoding: " + e.getMessage()) {
            ;
                }
        }
        else            {
                list.append((X509CertificateHolder)o);
            }
        )        {
            Object o = it.next(
    }
    return list
    }

}