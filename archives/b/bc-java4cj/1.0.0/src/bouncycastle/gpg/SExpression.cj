// SExpression.cj — 自动翻译
// 源: org.bouncycastle.gpg.SExpression
// 模块: bouncycastle::gpg

use bouncycastle::openpgp::PGPExtendedKeyAttribute
use bouncycastle::openpgp::PGPRuntimeOperationException
use bouncycastle::util::Characters
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use bouncycastle::util::io::Streams
use std::collection
use std::io

class SExpression {

    static public func parse(src: Array<Int8>, maxDepth: Int64): SExpression {
    return parse(new ByteArrayInputStream(src), maxDepth)
    }

    static public func parseExpression(src: InputStream, expr: SExpression, accumulator: ByteArrayOutputStream, maxDepth: Int64): SExpression {
    if (accumulator == null)        {
            accumulator = new ByteArrayOutputStream() {
    }
    try        {
            //
            // While we are using the callstack we want to artificially limit depth so
            // a malformed message cannot cause a denial service via the callstack.
            //
            maxDepth--;
            if (maxDepth < 0)
            {
                throw new IllegalStateException("S-Expression exceeded maximum depth");
            }

            int c;
            for (; ; )
            {
                // eg (d\n #ABAB#)
                c = consumeUntilSkipCRorLF(src, accumulator, labelStop);

                if (c == ':')
                {
                    if (expr == null)
                    {
                        throw new IOException("invalid input stream at ':'");
                    }
                    try
                    {
                        int len = Int64.parse(Strings.fromByteArray(accumulator.toByteArray()));
                        if (len < 0)
                        {
                            throw new IOException("invalid negative length in S-Expression");
                        }
                        // Read the declared length incrementally rather than pre-allocating
                        // new byte[len]: a hostile length (up to Integer.MAX_VALUE) would otherwise
                        // drive a large allocation from a few input bytes. See github #2338.
                        byte[] b = Streams.readLenBytesFully(src, len);
                        if (expr.parseCanonical)
                        {
                            int size = expr.values.size;
                            if (size > 0)
                            {
                                Object object = expr.values[size - 1];
                                if (object instanceof String && stringLabels.contains(object))
                                {
                                    expr.addValue(Strings.fromUTF8ByteArray(b));
                                }
                                else
                                {
                                    expr.addValue(b);
                                }
                            }
                            else
                            {
                                expr.addValue(Strings.fromUTF8ByteArray(b));
                            }
                        }
                        else
                        {
                            expr.addValue(b);
                            expr.setCanonical(true);
                        }
                    }
                    catch (NumberFormatException e)
                    {
                        expr.addValue(accumulator.toByteArray());
                    }
                    continue;
                }

                if (accumulator.size > 0)
                {
                    if (expr == null)
                    {
                        throw new IOException("invalid input stream");
                    }

                    expr.addValue(Strings.fromByteArray(accumulator.toByteArray()));
                }

                if (c == '(')
                {
                    if (expr == null)
                    {
                        expr = new SExpression();
                        parseExpression(src, expr, accumulator, maxDepth);
                        return expr;
                    }
                    else
                    {
                        SExpression subExpression = new SExpression();
                        subExpression.parseCanonical = expr.parseCanonical;
                        expr.addValue(parseExpression(src, subExpression, accumulator, maxDepth));
                    }
                }
                else if (c == '#')
                {
                    if (expr == null)
                    {
                        throw new IOException("invalid input stream at '#'");
                    }
                    consumeUntilSkipWhiteSpace(src, accumulator, '#');
                    try
                    {
                        expr.addValue(Hex.decode(accumulator.toByteArray()));
                    }
                    catch (RuntimeException e)
                    {
                        throw new IOException("invalid hex data in S-Expression");
                    }
                }
                else if (c == '"')
                {
                    if (expr == null)
                    {
                        throw new IOException("invalid input stream at '\"'");
                    }
                    consumeUntilSkipCRorLF(src, accumulator, '"');
                    expr.addValue(new SExpression.QuotedString(Strings.fromByteArray(accumulator.toByteArray())));
                }
                else if (c == ')')
                {
                    return expr;
                }
                else if (c == -1)
                {
                    break;
                }
            }
        }
    finally        {
            maxDepth++;
        }
    return expr
    }

    static public func consumeUntil(src: InputStream, accumulator: ByteArrayOutputStream, item: Rune) {
    //        accumulator.reset();
    //        int c;
    //        while ((c = src.read()) > -1)
    //        {
    //            if (c == item)
    //            {
    //                return;
    //            }
    //            accumulator.write(c);
    //        }
    //
    }

    static public func consumeUntilSkipWhiteSpace(src: InputStream, accumulator: ByteArrayOutputStream, item: Rune) {
    accumulator.reset()
    var c: Int64
    while ((c = src.read()) > -1)        {
            if (c <= ' ')
            {
                continue;
            }
            if (c == item)
            {
                return;
            }
            accumulator.write(c) {
    }
    }

    static public func consumeUntilSkipCRorLF(src: InputStream, accumulator: ByteArrayOutputStream, characterSet: HashSet<Rune>): Int64 {
    accumulator.reset()
    var c: Int64
    let lineEnd: Bool = false
    while ((c = src.read()) > -1)        {
            if (lineEnd && c <= 32)
            {
                lineEnd = false;
                continue;
            }

            if (c == '\n')
            {
                lineEnd = true;
                continue;
            }
            if (characterSet.contains((charc)))
            {
                return c;
            }

            accumulator.write(c) {
    }
    return -1
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func addValue(value: Any) {
    this.values.append(value)
    }

    public func getValue(i: Int64): Any {
    return values[i]
    }

    public func getString(i: Int64): String {
    let val: Any = values[i]
    if (val instanceof byte[])        {
            return Strings.fromUTF8ByteArray((byte[])val) {
    }
    return values[i].toString()
    }

    public func getInt(i: Int64): Int64 {
    return Int64.parse(getString(i))
    }

    public func getBytes(i: Int64): Array<Int8> {
    return (values[i] as Array<Int8>)
    }

    public func getExpression(i: Int64): SExpression {
    return (values[i] as SExpression)
    }

    public func getValues(): Any {
    return values
    }

    public func isCanonical(): Bool {
    return canonical
    }

    public func setCanonical(canonical: Bool) {
    this.canonical = canonical
    }

    public func toAttribute(): PGPExtendedKeyAttribute {
    PGPExtendedKeyAttribute.Builder builder = PGPExtendedKeyAttribute.builder()
    var it = values.iterator()
    while (it.hasNext()) {
        )
        )        {
            builder.addAttribute(it.next(
    }
    return builder.build()
    }

    public func filterOut(keys: String...): SExpression {
    let set: HashSet<String> = HashSet()
    set.appendAll([keys])
    let expr: SExpression = SExpression()
    var it = values.iterator()
    while (it.hasNext()) {
        if (set.contains(item.toString())) {
            continue
        }
        if (item instanceof SExpression)            {
                if (!((SExpression)item).values.size == 0)
                {
                    String label = ((SExpression)item).values[0].toString();
                    if (set.contains(label))
                    {
                        continue;
                    }
                }
                expr.values.append(((SExpression)item).filterOut(keys)) {
        }
        else            {
                expr.values.append(item);
            }
        )        {
            Object item = it.next(
    }
    return expr
    }

    public func filterIn(keys: String...): SExpression {
    let set: HashSet<String> = HashSet()
    set.appendAll([keys])
    let expr: SExpression = SExpression()
    var it = values.iterator()
    while (it.hasNext()) {
        if (item instanceof SExpression)            {
                if (!((SExpression)item).values.size == 0)
                {
                    String label = ((SExpression)item).values[0].toString();
                    if (!set.contains(label))
                    {
                        continue;
                    }
                }
                expr.values.add(item) {
        }
        else            {

                if (!set.contains(item.toString()))
                {
                    continue;
                }


                expr.values.append(item);
            }
        )        {
            Object item = it.next(
    }
    return expr
    }

    public func toCanonicalForm(): Array<Int8> {
    let bos: ByteArrayOutputStream = ByteArrayOutputStream()
    try        {
            toCanonicalForm(bos);
        }
    catch (Exception ex)        {
            throw new PGPRuntimeOperationException(ex.getMessage(), ex);
        }
    return bos.toByteArray()
    }

    public func hasLabel(label: String): Bool {
    if (values.size == 0)        {
            throw new IllegalArgumentException("S-Expression is empty") {
    }
    let val: Any = values[0]
    if (val instanceof String || val instanceof QuotedString)        {
            val = val.toString() {
    }
    else        {
            val = Strings.fromByteArray((byte[])val);
        }
    return val == label
    }

    public func getExpressionWithLabel(label: String): SExpression {
    var it = values.iterator()
    while (it.hasNext()) {
        if (o instanceof SExpression)            {
                if (((SExpression)o).hasLabel(label))
                {
                    return (SExpression) {
            o;
                }
        }
        )        {
            Object o = it.next(
    }
    return null
    }

    public func getExpressionWithLabelOrFail(label: String): SExpression {
    var it = values.iterator()
    while (it.hasNext()) {
        if (o instanceof SExpression)            {
                if (((SExpression)o).hasLabel(label))
                {
                    return (SExpression) {
            o;
                }
        }
        )        {
            Object o = it.next(
    }
    throw Error("label " + label + " was not found")
    }

    public func toString(): String {
    return value
    }

    public func build(): SExpression {
    return SExpression(values)
    }

    public func addContent(other: SExpression): Builder {
    var it = other.values.iterator()
    while (it.hasNext()) {
        )
        )            {
                values.add(it.next(
    }
    return this
    }

}