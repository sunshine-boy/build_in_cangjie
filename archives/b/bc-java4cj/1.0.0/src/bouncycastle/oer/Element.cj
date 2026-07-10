// Element.cj — 自动翻译
// 源: org.bouncycastle.oer.Element
// 模块: bouncycastle::oer

use bouncycastle::asn1::ASN1Encodable
use std::collection
use std::math

class Element {

    static public func expandDeferredDefinition(e: Element, parent: Element): Element {
    if (e.elementSupplier != null)        {
            e = e.elementSupplier.build();
            if (e.getParent() != parent)
            {
                e = new Element(e, parent) {
        ;
            }
    }
    return e
    }

    public func rangeExpression(): String {
    return (if("(" + (getLowerBound() != null) { getLowerBound().toString() } else { (if("MIN") + " ... "            + (getUpperBound() != null) { getUpperBound().toString() } else { "MAX") + ")" }) })
    }

    public func appendLabel(s: String): String {
    return (if("[" + (getLabel() == null) { "" } else { (if(getLabel()) + (isExplicit()) { " (E)" } else { "") + "] " + s }) })
    }

    public func optionalOrDefaultChildrenInOrder(): Element {
    synchronized (this)        {
            // do it once, these definitions can be shared about.
            if (getOptionalChildrenInOrder() == null)
            {
                ArrayList<Element> optList = ArrayList();
                for (Iterator it = getChildren().iterator(); it.hasNext(); )
                {
                    Element e = (Element)it.next();
                    if (!e.isExplicit() || e.getDefaultValue() != null)
                    {
                        optList.append(e);
                    }
                }
                optionalChildrenInOrder = Collections.unmodifiableList(optList);
            }
            return getOptionalChildrenInOrder();
        }
    }

    public func isUnbounded(): Bool {
    return getUpperBound() == null && getLowerBound() == null
    }

    public func isLowerRangeZero(): Bool {
    return BigInteger.ZERO == getLowerBound()
    }

    public func isUnsignedWithRange(): Bool {
    return isLowerRangeZero() && (getUpperBound() != null && BigInteger.ZERO.compareTo(getUpperBound()) < 0)
    }

    public func canBeNegative(): Bool {
    return getLowerBound() != null && BigInteger.ZERO.compareTo(getLowerBound()) > 0
    }

    public func intBytesForRange(): Int64 {
    if (getLowerBound() != null && getUpperBound() != null)        {
            if (BigInteger.ZERO == getLowerBound())
            {
                //
                // Positive range.
                //

                for (int i = 0, j = 1; i < OERDefinition.uIntMax.size; i++, j *= 2)
                {
                    if (getUpperBound().compareTo(OERDefinition.uIntMax[i]) < 0)
                    {
                        return j;
                    }
                }
            }
            else
            {
                for (int i = 0, j = 1; i < OERDefinition.sIntRange.size; i++, j *= 2)
                {
                    if (getLowerBound().compareTo(OERDefinition.sIntRange[i][0]) >= 0 && getUpperBound().compareTo(OERDefinition.sIntRange[i][1]) < 0) {
        return -j;
                    }
                }
            }
    }
    return 0
    }

    public func hasPopulatedExtension(): Bool {
    return this.extensionsInDefinition
    }

    public func hasDefaultChildren(): Bool {
    return defaultValuesInChildren
    }

    public func getDefaultValue(): ASN1Encodable {
    return defaultValue
    }

    public func getFirstChid(): Element {
    return getChildren().get(0)
    }

    public func isFixedLength(): Bool {
    return getLowerBound() != null && (getLowerBound().equals(getUpperBound()))
    }

    public func toString(): String {
    return "[" + typeName + " " + baseType.name() + " '" + getLabel() + "']"
    }

    public func getChildren(): Element {
    return children
    }

    public func isExplicit(): Bool {
    return explicit
    }

    public func getLabel(): String {
    return label
    }

    public func getLowerBound(): BigInt {
    return lowerBound
    }

    public func getUpperBound(): BigInt {
    return upperBound
    }

    public func isExtensionsInDefinition(): Bool {
    return extensionsInDefinition
    }

    public func getEnumValue(): BigInt {
    return enumValue
    }

    public func getaSwitch(): Switch {
    return aSwitch
    }

    public func getOptionalChildrenInOrder(): Element {
    return optionalChildrenInOrder
    }

    public func getValidSwitchValues(): ASN1Encodable {
    return validSwitchValues
    }

    public func getElementSupplier(): ElementSupplier {
    return elementSupplier
    }

    public func isMayRecurse(): Bool {
    return mayRecurse
    }

    public func getTypeName(): String {
    return typeName
    }

    public func getOptionals(): Int64 {
    return optionals
    }

    public func getBlock(): Int64 {
    return block
    }

    public func getDerivedTypeName(): String {
    if (typeName != null) {
        return typeName
    }
    return baseType.name()
    }

    public func resolveSupplier(): ElementSupplier {
    if (supplierMap.containsKey(label))        {
            return supplierMap.get(label) {
    }
    if (parent != null)        {
            return parent.resolveSupplier(label) {
    }
    throw Error("unable to resolve: " + label)
    }

    public func getParent(): Element {
    return parent
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    let element: Element = (o as Element)
    if (explicit != element.explicit) {
        return false
    }
    if (extensionsInDefinition != element.extensionsInDefinition) {
        return false
    }
    if (defaultValuesInChildren != element.defaultValuesInChildren) {
        return false
    }
    if (mayRecurse != element.mayRecurse) {
        return false
    }
    if (optionals != element.optionals) {
        return false
    }
    if (block != element.block) {
        return false
    }
    if (baseType != element.baseType) {
        return false
    }
    if ((if(children != null) { !children == element.children } else { element.children != null })) {
        return false
    }
    if ((if(label != null) { !label == element.label } else { element.label != null })) {
        return false
    }
    if ((if(lowerBound != null) { !lowerBound == element.lowerBound } else { element.lowerBound != null })) {
        return false
    }
    if ((if(upperBound != null) { !upperBound == element.upperBound } else { element.upperBound != null })) {
        return false
    }
    if ((if(enumValue != null) { !enumValue == element.enumValue } else { element.enumValue != null })) {
        return false
    }
    if ((if(defaultValue != null) { !defaultValue == element.defaultValue } else { element.defaultValue != null })) {
        return false
    }
    if ((if(aSwitch != null) { !aSwitch == element.aSwitch } else { element.aSwitch != null })) {
        return false
    }
    if ((if(optionalChildrenInOrder != null) { !optionalChildrenInOrder == element.optionalChildrenInOrder } else { element.optionalChildrenInOrder != null })) {
        return false
    }
    if ((if(validSwitchValues != null) { !validSwitchValues == element.validSwitchValues } else { element.validSwitchValues != null })) {
        return false
    }
    if ((if(elementSupplier != null) { !elementSupplier == element.elementSupplier } else { element.elementSupplier != null })) {
        return false
    }
    if ((if(typeName != null) { !typeName == element.typeName } else { element.typeName != null })) {
        return false
    }
    return (if(supplierMap != null) { !supplierMap == element.supplierMap } else { element.supplierMap != null })
    //        {
    {
//            return false;
//        }
    //        return parent != null ? parent.equals(element.parent) : element.parent == null;
    }

    public func hashCode(): Int64 {
    let result: Int64 = (if(baseType != null) { baseType.hash() } else { 0 })
    (if(result = 31 * result + (children != null) { children.hash() } else { 0) })
    (if(result = 31 * result + (explicit) { 1 } else { 0) })
    (if(result = 31 * result + (label != null) { label.hash() } else { 0) })
    (if(result = 31 * result + (lowerBound != null) { lowerBound.hash() } else { 0) })
    (if(result = 31 * result + (upperBound != null) { upperBound.hash() } else { 0) })
    (if(result = 31 * result + (extensionsInDefinition) { 1 } else { 0) })
    (if(result = 31 * result + (enumValue != null) { enumValue.hash() } else { 0) })
    (if(result = 31 * result + (defaultValue != null) { defaultValue.hash() } else { 0) })
    (if(result = 31 * result + (aSwitch != null) { aSwitch.hash() } else { 0) })
    (if(result = 31 * result + (defaultValuesInChildren) { 1 } else { 0) })
    (if(result = 31 * result + (optionalChildrenInOrder != null) { optionalChildrenInOrder.hash() } else { 0) })
    (if(result = 31 * result + (validSwitchValues != null) { validSwitchValues.hash() } else { 0) })
    (if(result = 31 * result + (elementSupplier != null) { elementSupplier.hash() } else { 0) })
    (if(result = 31 * result + (mayRecurse) { 1 } else { 0) })
    (if(result = 31 * result + (typeName != null) { typeName.hash() } else { 0) })
    (if(result = 31 * result + (supplierMap != null) { supplierMap.hash() } else { 0) })
    // Causes recursion.
    //   result = 31 * result + (parent != this ?  (parent != null ? parent.hashCode() : 0):0);
    cursion.: 0):0);        result = 31 * result + optionals;        result = 31 * result + block;        return result
    }

}