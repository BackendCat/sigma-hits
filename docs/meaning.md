# What a hit means

Give the checker a stream already selected for the rules' logsource.
Each JSON line is one flat event. Use the same spelling and scalar type
as the source field. Dots are literal parts of names. No alias lookup,
channel filtering or type conversion happens during matching.

1. A field exists exactly when the object has that key. A missing key fails
   every positive value test. Null matches JSON null. An empty string matches
   an empty string. Booleans and integers match their own type and value.
2. Text matches the entire pattern. Read backslashes from left to right.
   Before star, question mark or backslash consume the pair as one literal.
   Keep other backslashes. A question mark takes one Unicode scalar. A star
   takes any number, including zero. Include newlines. Fold case per scalar
   unless cased. With windash treat hyphen, slash and U+2013 to U+2015 alike.
3. Contains adds a star at each end. Startswith adds one at the end.
   Endswith adds one at the start. Add them after reading escapes.
4. A field list needs any item. With all, require every item on the same
   field. A map needs every entry. A list of maps needs any map. A keyword
   list needs any pattern anywhere in any single text value. In a keyword
   map with the key '|all', each keyword must occur in some text value.
   Different keywords can match different values. Never join
   values or search field names. Exclude the EVTX provenance fields
   __file, __offset, __id and __written from keyword search.
5. Evaluate the named selections. In a condition, parentheses group,
   1 of takes any matching name, all of takes every matching name. Match
   the full identifier with case preserved and star as the wildcard.
   Both them and wildcard expansions skip names beginning with an
   underscore. An explicit name can still refer to one. Empty expansion
   is an error. Then apply not, and, or, in that order. A list of conditions
   requires any condition. A true result is one hit, even with several
   matching branches. Negating a failed value test on a missing key is true.
6. Keep one decision for each occurrence, including repeated IDs and paths.
   Check each accepted rule on every valid line. Count malformed input and
   never give a clean status for an incomplete run.

## Reading the formal definition

The reader resolves names to field slots and expands lists into Both
and Either. Absence is an empty slot. Present values carry a tag followed
by their content. The tags distinguish null, integer, text and boolean.
A view of a field can fold case or dash forms. Keyword search uses the
list of folded text contents. A text pattern cannot consume a type tag.

In the wildcard table the left edge of the empty input row is true.
On a fresh character the left edge is false. Read across the pattern.
A star can use the cell to the left (zero characters) or above (one
more). A literal or question mark needs the diagonal cell and a matching
character. The last cell after the last character answers the test.

The compiler pushes negation down the tree by exchanging Both and Either.
Its correctness law holds for every record, including absent fields.
The input adapter, projection and output formatting sit outside this law.

## Additional modifiers

The [Sigma modifier definitions](https://sigmahq.io/sigma-specification/specification/sigma-appendix-modifiers.html)
give the operations. This profile accepts these exact chains.

* cidr takes an IPv4 or IPv6 address, slash and decimal prefix length.
  Require a string address of the same family. Ignore host bits in
  the operand. An invalid record address fails the predicate.
* fieldref compares two present values of the same type. Compare text
  with the default scalar case fold. With fieldref|contains require
  two strings and search for the other field as literal text.
* base64|contains looks for the padded RFC 4648 encoding of UTF-8.
  base64offset|contains searches the complete six-bit groups inside
  the operand at any of the three possible alignments. Prefix the
  latter chain with wide or utf16le for UTF-16LE without a BOM.
  Use nonempty literal text up to 65536 UTF-8 bytes without star or
  question mark. Each offset must supply a complete group. The
  resulting text comparison uses the default case fold.
* A list in these forms means any operand. Refuse other combinations
  with these modifiers. Refuse re even with i, m or s flags.
