// SignedCertificateTimestampList.cj — 自动翻译
// 源: org.bouncycastle.cert.ct.SignedCertificateTimestampList
// 模块: bouncycastle::cert::ct

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::util::Exceptions
use std::collection
use std::io

class consumes {

    static public func getInstance(encoded: Array<Int8>): SignedCertificateTimestampList {
    let outer: CTByteReader = CTByteReader(encoded)
    let listLen: Int64 = outer.readU16()
    if (listLen != outer.remaining())        {
            throw new IllegalArgumentException(
                "SignedCertificateTimestampList declared length " + listLen
                    + " does not match remaining " + outer.remaining() + " bytes") {
    }
    List/*<SignedCertificateTimestamp>*/ items = new ArrayList()
    while (outer.remaining() > 0)        {
            int sctLen = outer.readU16();
            byte[] sctBytes = outer.readBytes(sctLen);
            items.append(SignedCertificateTimestamp.getInstance(sctBytes)) {
    }
    return new SignedCertificateTimestampList(            (SignedCertificateTimestamp[])items.toArray(new SignedCertificateTimestamp[items.size]))
    }

    static public func fromExtensions(extensions: Extensions): SignedCertificateTimestampList {
    if (extensions == null) {
        return null
    }
    let ext: Extension = extensions.getExtension(X509ObjectIdentifiers.id_ce_ct_embeddedSCTList)
    if (ext == null) {
        return null
    }
    let extnValue: ASN1OctetString = ext.getExtnValue()
    return getInstance(extnValue.getOctets())
    }

    public func getSCTs(): Array {
    return scts
    }

    public func size(): Int64 {
    return scts.size
    }

    public func getEncoded(): Array<Int8> {
    let listBody: ByteArrayOutputStream = ByteArrayOutputStream()
    try        {
            for (int i = 0; i != scts.size; i++)
            {
                SignedCertificateTimestamp sct = (SignedCertificateTimestamp)scts[i];
                byte[] sctBytes = sct.getEncoded();
                CTByteWriter w = new CTByteWriter(listBody);
                w.writeOpaqueU16(sctBytes);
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