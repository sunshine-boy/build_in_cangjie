// ExtensionsGenerator.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.ExtensionsGenerator
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1ParsingException
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use std::collection
use std::io

class ExtensionsGenerator {

    public func reset() {
    extensions = new Hashtable()
    extOrdering = new Vector()
    }

    public func addExtension(oid: ASN1ObjectIdentifier, critical: Bool, value: ASN1Encodable) {
    let existingExtension: Extension = (extensions[oid] as Extension)
    if (existingExtension != null)        {
            implAddExtensionDup(existingExtension, critical, value.toASN1Primitive().getEncoded(ASN1Encoding.DER)) {
    }
    else        {
            implAddExtension(new Extension(oid, critical, new DEROctetString(value)));
        }
    }

    public func addExtensions(extensions: Extensions) {
    let oids: Array<ASN1ObjectIdentifier> = extensions.getExtensionOIDs()
    var i = 0
    while (i != oids.size) {
        let ident: ASN1ObjectIdentifier = oids[i]
        let ext: Extension = extensions.getExtension(ident)
        addExtension(ASN1ObjectIdentifier.getInstance(ident), ext.isCritical(), ext.getExtnValue().getOctets())
        i++
    }
    }

    public func replaceExtension(oid: ASN1ObjectIdentifier, critical: Bool, value: ASN1Encodable) {
    replaceExtension(new Extension(oid, critical, new DEROctetString(value)))
    }

    public func removeExtension(oid: ASN1ObjectIdentifier) {
    if (!hasExtension(oid))        {
            throw new IllegalArgumentException("extension " + oid + " not present") {
    }
    extOrdering.removeElement(oid)
    extensions.remove(oid)
    }

    public func hasExtension(oid: ASN1ObjectIdentifier): Bool {
    return extensions.containsKey(oid)
    }

    public func getExtension(oid: ASN1ObjectIdentifier): Extension {
    return (extensions[oid] as Extension)
    }

    public func isEmpty(): Bool {
    return extOrdering.size == 0
    }

    public func generate(): Extensions {
    let exts: Array<Extension> = Array<Extension>(extOrdering.size)
    var i = 0
    while (i != extOrdering.size) {
        exts[i] = (Extension)extensions[extOrdering.elementAt(i])
        i++
    }
    return Extensions(exts)
    }

    public func implAddExtension(extension: Extension) {
    extOrdering.addElement(extension.getExtnId())
    extensions.put(extension.getExtnId(), extension)
    }

    public func implAddExtensionDup(existingExtension: Extension, critical: Bool, value: Array<Int8>) {
    let oid: ASN1ObjectIdentifier = existingExtension.getExtnId()
    if (!dupsAllowed.contains(oid))        {
            throw new IllegalArgumentException("extension " + oid + " already added") {
    }
    let seq1: ASN1Sequence = ASN1Sequence.getInstance(            DEROctetString.getInstance(existingExtension.getExtnValue()).getOctets())
    let seq2: ASN1Sequence = ASN1Sequence.getInstance(value)
    let items: ASN1EncodableVector = new ASN1EncodableVector(seq1.size + seq2.size)
    var en = seq1.getObjects()
    while (en.hasMoreElements()) {
        en.nextElement())
        )        {
            items.add((ASN1Encodable
    }
    var en = seq2.getObjects()
    while (en.hasMoreElements()) {
        en.nextElement())
        )        {
            items.add((ASN1Encodable
    }
    try        {
            extensions.put(oid, new Extension(oid, critical, new DEROctetString(new DERSequence(items))));
        }
    catch (IOException e)        {
            throw new ASN1ParsingException(e.getMessage(), e);
        }
    }

}