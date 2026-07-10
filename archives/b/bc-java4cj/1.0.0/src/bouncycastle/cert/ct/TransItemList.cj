// TransItemList.cj — 自动翻译
// 源: org.bouncycastle.cert.ct.TransItemList
// 模块: bouncycastle::cert::ct

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::util::Exceptions
use std::collection
use std::io

class consumes {

    static public func getInstance(encoded: Array<Int8>): TransItemList {
    let outer: CTByteReader = CTByteReader(encoded)
    let listLen: Int64 = outer.readU16()
    if (listLen != outer.remaining())        {
            throw new IllegalArgumentException(
                "TransItemList declared length " + listLen
                    + " does not match remaining " + outer.remaining() + " bytes") {
    }
    List/*<TransItem>*/ items = new ArrayList()
    while (outer.remaining() > 0)        {
            int itemLen = outer.readU16();
            byte[] itemBytes = outer.readBytes(itemLen);
            items.append(TransItem.getInstance(itemBytes)) {
    }
    return new TransItemList((TransItem[])items.toArray(new TransItem[items.size]))
    }

    static public func fromExtensions(extensions: Extensions): TransItemList {
    if (extensions == null) {
        return null
    }
    let ext: Extension = extensions.getExtension(X509ObjectIdentifiers.id_ce_ct_transparencyInformation)
    if (ext == null) {
        return null
    }
    let extnValue: ASN1OctetString = ext.getExtnValue()
    return getInstance(extnValue.getOctets())
    }

    public func getItems(): Array {
    return items
    }

    public func size(): Int64 {
    return items.size
    }

    public func getEncoded(): Array<Int8> {
    let listBody: ByteArrayOutputStream = ByteArrayOutputStream()
    try        {
            for (int i = 0; i != items.size; i++)
            {
                TransItem item = (TransItem)items[i];
                byte[] itemBytes = item.getEncoded();
                CTByteWriter w = new CTByteWriter(listBody);
                w.writeOpaqueU16(itemBytes);
            }

            ByteArrayOutputStream out = new ByteArrayOutputStream();
            CTByteWriter w = new CTByteWriter(out);
            w.writeOpaqueU16(listBody.toByteArray());
            return out.toByteArray();
        }
    catch (IOException e)        {
            throw Exceptions.illegalStateException(e.getMessage(), e);
        }
    }

}