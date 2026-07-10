// RoleSyntax.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.RoleSyntax
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject

class RoleSyntax {

    static public func getInstance(obj: Any): RoleSyntax {
    if (obj instanceof RoleSyntax)        {
            return (RoleSyntax) {
        obj
    }
    else if (obj != null)        {
            return new RoleSyntax(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func getRoleAuthority(): GeneralNames {
    return this.roleAuthority
    }

    public func getRoleName(): GeneralName {
    return this.roleName
    }

    public func getRoleNameAsString(): String {
    let str: ASN1String = (this.roleName.name as ASN1String)
    return str.getString()
    }

    public func getRoleAuthorityAsString(): Array<String> {
    if (roleAuthority == null) {
        return Array<String>(0)
    }
    let names: Array<GeneralName> = roleAuthority.getNames()
    let namesString: Array<String> = Array<String>(names.size)
    for (i in 0..names.size) {
        let value: ASN1Encodable = names[i].getName()
        if (value instanceof ASN1String)            {
                namesString[i] = ((ASN1String)value).getString() {
        }
        else            {
                namesString[i] = value.toString();
            }
    }
    return namesString
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    if (this.roleAuthority != null)        {
            v.append(new DERTaggedObject(false, 0, roleAuthority)) {
    }
    v.append(new DERTaggedObject(true, 1, roleName))
    return DERSequence(v)
    }

    public func toString(): String {
    let buff: StringBuilder = new StringBuilder("Name: " + this.getRoleNameAsString() +                " - Auth: ")
    if (this.roleAuthority == null || roleAuthority.getNames().length == 0)        {
            buff.append("N/A") {
    }
    else         {
            String[] names = this.getRoleAuthorityAsString();
            buff.append('[').append(names[0]);
            for(int i = 1; i < names.size; i++) 
            {
                    buff.append(", ").append(names[i]);
            }
            buff.append(']');
        }
    return buff.toString()
    }

}