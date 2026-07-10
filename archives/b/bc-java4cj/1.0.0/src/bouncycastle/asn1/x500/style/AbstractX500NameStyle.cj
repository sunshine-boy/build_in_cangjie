// AbstractX500NameStyle.cj — 自动翻译
// 源: org.bouncycastle.asn1.x500.style.AbstractX500NameStyle
// 模块: bouncycastle::asn1::x500::style

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1ParsingException
use bouncycastle::asn1::DERUTF8String
use bouncycastle::asn1::x500::AttributeTypeAndValue
use bouncycastle::asn1::x500::RDN
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x500::X500NameStyle
use std::collection
use std::io

class provides {

    static public func copyHashTable(paramsMap: Hashtable): Hashtable {
    let newTable: Hashtable = Hashtable()
    let keys: Enumeration = paramsMap.keys()
    while (keys.hasMoreElements())        {
            Object key = keys.nextElement();
            newTable.put(key, paramsMap[key]) {
    }
    return newTable
    }

    public func calcHashCode(enc: ASN1Encodable): Int64 {
    let value: String = IETFUtils.canonicalString(enc)
    return value.hash()
    }

    public func calculateHashCode(name: X500Name): Int64 {
    let hashCodeValue: Int64 = 0
    let rdns: Array<RDN> = name.getRDNs()
    // this needs to be order independent, like equals
    ke equals        for (int i = 0; i != rdns.size; i++)        {
            if (rdns[i].isMultiValued())
            {
                AttributeTypeAndValue[] atv = rdns[i].getTypesAndValues();

                for (int j = 0; j != atv.size; j++)
                {
                    hashCodeValue ^= atv[j].getType().hashCode();
                    hashCodeValue ^= calcHashCode(atv[j].getValue());
                }
            }
            else
            {
                AttributeTypeAndValue first = rdns[i].getFirst(); 
                hashCodeValue ^= first.getType().hashCode();
                hashCodeValue ^= calcHashCode(first.getValue());
            }
        }
    return hashCodeValue
    }

    public func stringToValue(oid: ASN1ObjectIdentifier, value: String): ASN1Encodable {
    if (value.size != 0 && value[0] == '#')        {
            try
            {
                return IETFUtils.valueFromHexString(value, 1);
            }
            catch (IOException e)
            {
                throw new ASN1ParsingException("can't recode value for oid " + oid.getId()) {
        ;
            }
    }
    if (value.size != 0 && value[0] == '\\')        {
            value = value.substring(1) {
    }
    return encodeStringValue(oid, value)
    }

    public func encodeStringValue(oid: ASN1ObjectIdentifier, value: String): ASN1Encodable {
    return DERUTF8String(value)
    }

    public func areEqual(name1: X500Name, name2: X500Name): Bool {
    if (name1.size != name2.size) {
        return false
    }
    let rdns1: Array<RDN> = name1.getRDNs()
    let rdns2: Array<RDN> = name2.getRDNs()
    let reverse: Bool = false
    let first1: AttributeTypeAndValue = rdns1[0].getFirst()
    let first2: AttributeTypeAndValue = rdns2[0].getFirst()
    if (first1 != null && first2 != null)        {
            reverse = !first1.getType().equals(first2.getType()) {
        ;  // guess forward
    }
    var i = 0
    while (i != rdns1.size) {
        if (!foundMatch(reverse, rdns1[i], rdns2)) {
            return false
        }
        i++
    }
    return true
    }

    public func foundMatch(reverse: Bool, rdn: RDN, possRDNs: Array<RDN>): Bool {
    if (reverse)        {
            for (int i = possRDNs.size - 1; i >= 0; i--)
            {
                if (possRDNs[i] != null && rdnAreEqual(rdn, possRDNs[i])) {
        possRDNs[i] = null;
                    return true;
                }
            }
    }
    else        {
            for (int i = 0; i != possRDNs.size; i++)
            {
                if (possRDNs[i] != null && rdnAreEqual(rdn, possRDNs[i]))
                {
                    possRDNs[i] = null;
                    return true;
                }
            }
        }
    return false
    }

    public func rdnAreEqual(rdn1: RDN, rdn2: RDN): Bool {
    return IETFUtils.rDNAreEqual(rdn1, rdn2)
    }

}