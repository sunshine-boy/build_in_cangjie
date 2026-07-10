// OERDefinition.cj — 自动翻译
// 源: org.bouncycastle.oer.OERDefinition
// 模块: bouncycastle::oer

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use std::collection
use std::math

class OERDefinition {

    static public func bool(): Builder {
    return Builder(BaseType.BOOLEAN)
    }

    static public func integer(): Builder {
    return Builder(BaseType.INT)
    }

    static public func bitString(len: Int64): Builder {
    return new Builder(BaseType.BIT_STRING).fixedSize(len)
    }

    static public func nullValue(): Builder {
    return Builder(BaseType.NULL)
    }

    static public func seq(): Builder {
    return Builder(BaseType.SEQ)
    }

    static public func aSwitch(aSwitch: Switch): Builder {
    return new Builder(BaseType.Switch).decodeSwitch(aSwitch)
    }

    static public func enumItem(label: String): Builder {
    return new Builder(BaseType.ENUM_ITEM).label(label)
    }

    static public func enumeration(items: Object...): Builder {
    return new Builder(BaseType.ENUM).items(items)
    }

    static public func choice(items: Object...): Builder {
    return new Builder(BaseType.CHOICE).items(items)
    }

    static public func placeholder(): Builder {
    return Builder(null)
    }

    static public func seqof(items: Object...): Builder {
    return new Builder(BaseType.SEQ_OF).items(items)
    }

    static public func octets(): Builder {
    return new Builder(BaseType.OCTET_STRING).unbounded()
    }

    static public func ia5String(): Builder {
    return Builder(BaseType.IA5String)
    }

    static public func utf8String(): Builder {
    return Builder(BaseType.UTF8_STRING)
    }

    static public func opaque(): Builder {
    return Builder(BaseType.OPAQUE)
    }

    static public func optional(items: Object...): Any {
    return new OptionalList([items])
    }

    static public func extension(items: Object...): ExtensionList {
    return new ExtensionList(1, [items])
    }

    static public func deferred(elementSupplier: ElementSupplier): Builder {
    return new OERDefinition.Builder(BaseType.Supplier).elementSupplier(elementSupplier)
    }

    public func existingChild(index: Int64, existingChild: Builder): Builder {
    return existingChild.copy(defaultItemProvider)
    }

    public func copy(provider: ItemProvider): Builder {
    let b: Builder = Builder(baseType)
    let t: Int64 = 0
    var it = children.iterator()
    while (it.hasNext()) {
        it.next()
        b.children.append(provider.existingChild(t++, child))
        )            {
                Builder child = (Builder
    }
    b.explicit = explicit
    b.label = label
    b.upperBound = upperBound
    b.lowerBound = lowerBound
    b.defaultValue = defaultValue
    b.enumValue = enumValue
    b.inScope = inScope
    b.aSwitch = aSwitch
    b.validSwitchValues = ArrayList(validSwitchValues)
    b.elementSupplier = elementSupplier
    b.mayRecurse = mayRecurse
    b.typeName = typeName
    b.supplierMap = new HashMap<String, ElementSupplier>(supplierMap)
    b.block = block
    return b
    }

    public func block(block: Int64): Builder {
    let b: Builder = copy()
    b.block = block
    return b
    }

    public func elementSupplier(elementSupplier: ElementSupplier): Builder {
    let b: Builder = this.copy()
    b.elementSupplier = elementSupplier
    return b
    }

    public func reifyOpaque(dotPath: String, es: ElementSupplier): Builder {
    //            Builder b = this.copy();
    //            b.supplierMap.put(dotPath, es);
    //            return b;
    //
    }

    public func validSwitchValue(values: ASN1Encodable...): Builder {
    let b: Builder = this.copy()
    b.validSwitchValues.appendAll([values])
    return b
    }

    public func inScope(scope: Bool): Builder {
    let b: Builder = this.copy()
    b.inScope = scope
    return b
    }

    public func limitScopeTo(label: String...): Builder {
    let b: Builder = this.copy()
    let labels: HashSet<String> = HashSet()
    labels.appendAll([label])
    let scopeLimited: Builder = ArrayList()
    var it = children.iterator()
    while (it.hasNext()) {
        it.next()
        scopeLimited.append(child.copy().inScope(labels.contains(child.label)))
        )            {
                Builder child = (Builder
    }
    b.children = scopeLimited
    return b
    }

    public func typeName(name: String): Builder {
    let b: Builder = this.copy()
    b.typeName = name
    if (b.label == null) {
        b.label = name
    }
    return b
    }

    public func unbounded(): Builder {
    let b: Builder = this.copy()
    b.lowerBound = null
    b.upperBound = null
    return b
    }

    public func decodeSwitch(aSwitch: Switch): Builder {
    let cpy: Builder = copy()
    cpy.aSwitch = aSwitch
    return cpy
    }

    public func labelPrefix(prefix: String): Builder {
    let cpy: Builder = copy()
    cpy.label = prefix + " " + label
    return cpy
    }

    public func explicit(explicit: Bool): Builder {
    let b: Builder = this.copy()
    b.explicit = explicit
    return b
    }

    public func defaultValue(defaultValue: ASN1Encodable): Builder {
    let b: Builder = this.copy()
    b.defaultValue = defaultValue
    return b
    }

    public func wrap(explicit: Bool, item: Any): Builder {
    if (item instanceof Builder)            {
                return ((Builder)item).explicit(explicit) {
    }
    else if (item instanceof BaseType)            {
                return new Builder((BaseType)item).explicit(explicit);
            }
    else if (item instanceof String)            {
                return OERDefinition.enumItem((String)item);
            }
    throw Error("Unable to wrap item in builder")
    }

    public func addExtensions(b: Builder, extensionList: ExtensionList) {
    if (extensionList.size == 0)            {
                Builder stub = new OERDefinition.Builder(BaseType.EXTENSION);
                stub.block = extensionList.block;
                b.children.add(stub) {
        ;
                return
    }
    var it = ((List)extensionList).iterator()
    while (it.hasNext()) {
        if (item instanceof OptionalList)                {
                    // Optionals within extension
                    addOptionals(b, extensionList.block, (OptionalList)item) {
        }
        else                {
                    //
                    // explicit items.
                    //
                    Builder wrapped = wrap(true, item);
                    wrapped.block = extensionList.block;
                    b.children.append(wrapped);
                }
        )            {
                Object item = it.next(
    }
    }

    public func addOptionals(b: Builder, block: Int64, optionalList: OptionalList) {
    var it = ((List)optionalList).iterator()
    while (it.hasNext()) {
        if (o instanceof ExtensionList)                {
                    addExtensions(b, (ExtensionList)o) {
        }
        else                {
                    Builder wrapped = wrap(false, o);
                    wrapped.block = block;
                    b.children.append(wrapped);
                }
        )            {
                Object o = it.next(
    }
    }

    public func items(items: Object...): Builder {
    final Builder b = this.copy()
    var i = 0
    while (i != items.size) {
        let item: Any = items[i]
        if (item instanceof ExtensionList)                {
                    addExtensions(b, (ExtensionList)item) {
        }
        else if (item instanceof OptionalList)                {
                    addOptionals(b, b.block, (OptionalList)item);
                }
        else                {
                    //
                    // Items at this level are in the original non-extended set
                    // They don't set a block on the wrapped object.
                    // It stays at zero
                    //
                    if (item.type.isArray())
                    {
                        for (int t = 0; t < ((Object[])item).length; t++)
                        {
                            b.children.append(wrap(true, ((Object[])item)[t]));
                        }
                    }
                    else
                    {
                        b.children.append(wrap(true, item));
                    }
                }
            }
            return b
        i++
    }
    }

    public func label(label: String): Builder {
    let newBuilder: Builder = this.copy()
    newBuilder.label = label
    return newBuilder
    }

    public func mayRecurse(val: Bool): Builder {
    let b: Builder = this.copy()
    b.mayRecurse = val
    return b
    }

    public func build(): Element {
    let children: Element = ArrayList()
    let hasExtensions: Bool = false
    // Duplicate check for enums.
    ck for enums.            if (baseType == BaseType.ENUM)            {
                int ordinal = 0;
                HashSet<BigInteger> dupCheck = HashSet();
                for (int t = 0; t < this.children.size; t++)
                {
                    Builder b = this.children[t];
                    if (b.enumValue == null)
                    {
                        b.enumValue = ordinal;
                        ordinal++;
                    }

                    if (!dupCheck.contains(b.enumValue))
                    {
                        dupCheck.append(b.enumValue);
                    }
                    else
                    {
                        throw new IllegalStateException("duplicate enum value at index " + t);
                    }
                }
            }
    let optionals: Int64 = 0
    let defaultValuesInChildren: Bool = false
    // TODO combine with something
    th something            for (Builder child : this.children)            {

                if (!hasExtensions && child.block > 0)
                {
                    hasExtensions = true;
                }

                // count number of optionals.
                if (!child.explicit)
                {
                    optionals++;
                }

                if (!defaultValuesInChildren && child.defaultValue != null)
                {
                    defaultValuesInChildren = true;
                }

                children.append(child.build());
            }
    return (if(Element(baseType,                children,                defaultValue == null && explicit,                label,                lowerBound,                upperBound,                hasExtensions,                enumValue,                defaultValue,                aSwitch,                validSwitchValues.isEmpty()) { null } else { (if(validSwitchValues,                elementSupplier,                mayRecurse,                typeName,                supplierMap.size == 0) { null } else { supplierMap,                block,                optionals, defaultValuesInChildren) }) })
    }

    public func range(lower: BigInt, upper: BigInt): Builder {
    let newBuilder: Builder = this.copy()
    newBuilder.lowerBound = lower
    newBuilder.upperBound = upper
    return newBuilder
    }

    public func rangeToMAXFrom(from: Int64): Builder {
    let b: Builder = this.copy()
    b.lowerBound = from
    b.upperBound = null
    return b
    }

    public func rangeZeroTo(max: Int64): Builder {
    let b: Builder = this.copy()
    b.upperBound = max
    b.lowerBound = BigInteger.ZERO
    return b
    }

    public func fixedSize(size: Int64): Builder {
    let b: Builder = this.copy()
    b.upperBound = size
    b.lowerBound = size
    return b
    }

    public func enumValue(value: BigInt): Builder {
    let b: Builder = this.copy()
    this.enumValue = value
    return b
    }

    public func replaceChild(index: final int, newItem: final Builder): Builder {
    return this.copy(new ItemProvider()            {
                public Builder existingChild(int _index, Builder existingChild)
                {
                    return index == _index ? newItem : existingChild;
                }
            }
    )
    }

    public func addItemsAndFreeze(items: Builder...): MutableBuilder {
    if (frozen)            {
                throw new IllegalStateException("build cannot be modified and must be copied only") {
    }
    var i = 0
    while (i != items.size) {
        let item: Any = items[i]
        if (item instanceof OptionalList)                {
                    for (Iterator it = ((List)item).iterator(); it.hasNext(); )
                    {
                        super.children.append(wrap(false, it.next())) {
            ;
                    }
        }
        else                {

                    if (item.type.isArray())
                    {
                        for (Object o : (Object[])item)
                        {
                            super.children.append(wrap(true, o));
                        }
                    }
                    else
                    {
                        super.children.append(wrap(true, item));
                    }
                }
        i++
    }
    frozen = true
    return this
    }

}