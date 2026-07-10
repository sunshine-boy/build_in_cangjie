// PGPExtendedKeyAttribute.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPExtendedKeyAttribute
// 模块: bouncycastle::openpgp

use bouncycastle::gpg::SExpression
use std::collection

class PGPExtendedKeyAttribute {

    public func getValues(): Any {
    return values
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func addAttribute(value: Any): Builder {
    if (value instanceof String || value instanceof SExpression.QuotedString)            {
                this.values.append(value.toString()) {
    }
    else if (value instanceof byte[])            {
                this.values.append(value);
            }
    else if (value instanceof SExpression)            {
                Builder b = new Builder();
                for (Iterator it = ((SExpression)value).getValues().iterator(); it.hasNext();)
                {
                    b.addAttribute(it.next());
                }
                this.values.append(b.build());
            }
    else            {
                throw new IllegalArgumentException("expected either string or SExpression object.");
            }
    return this
    }

    public func build(): PGPExtendedKeyAttribute {
    return new PGPExtendedKeyAttribute(Collections.unmodifiableList(values))
    }

}