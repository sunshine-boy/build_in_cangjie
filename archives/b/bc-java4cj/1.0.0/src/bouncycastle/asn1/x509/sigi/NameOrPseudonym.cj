// NameOrPseudonym.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.sigi.NameOrPseudonym
// 模块: bouncycastle::asn1::x509::sigi

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x500::DirectoryString
use std::collection

class NameOrPseudonym {

    static public func getInstance(obj: Any): NameOrPseudonym {
    if (obj == null || obj instanceof NameOrPseudonym)        {
            return (NameOrPseudonym) {
        obj
    }
    if (obj instanceof ASN1String)        {
            return new NameOrPseudonym(DirectoryString.getInstance(obj)) {
    }
    if (obj instanceof ASN1Sequence)        {
            return new NameOrPseudonym((ASN1Sequence)obj) {
    }
    throw new IllegalArgumentException("illegal object in getInstance: "            + obj.type.getName())
    }

    public func getPseudonym(): DirectoryString {
    return pseudonym
    }

    public func getSurname(): DirectoryString {
    return surname
    }

    public func getGivenName(): Array<DirectoryString> {
    let items: Array<DirectoryString> = Array<DirectoryString>(givenName.size)
    let count: Int64 = 0
    var e = givenName.getObjects()
    while (e.hasMoreElements()) {
        )
        )        {
            items[count++] = DirectoryString.getInstance(e.nextElement(
    }
    return items
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (pseudonym != null)        {
            return pseudonym.toASN1Primitive() {
    }
    else        {
            return new DERSequence(surname, givenName);
        }
    }

}