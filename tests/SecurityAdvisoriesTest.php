<?php declare(strict_types=1);

namespace Rhukster\DomSanitizer;

use PHPUnit\Framework\TestCase;

final class SecurityAdvisoriesTest extends TestCase
{
    /** @dataProvider processingInstructionProvider */
    public function testProcessingInstructionsAreRemoved(int $mode, string $input): void
    {
        $sanitizer = new DOMSanitizer($mode);
        // Output preferences must not disable security filtering.
        $output = $sanitizer->sanitize($input, [
            'remove-php-tags' => false,
            'remove-xml-tags' => false,
            'compress-output' => false,
        ]);
        $this->assertStringNotContainsString('<?x ', $output);
        $this->assertStringNotContainsString('<?xml-stylesheet', $output);
        $this->assertStringNotContainsString('<?php', $output);
        $this->assertStringNotContainsString('onerror', $output);
        $this->assertStringContainsString('safe', $output);
    }

    public static function processingInstructionProvider(): array
    {
        return [
            'reported SVG' => [DOMSanitizer::SVG, '<svg xmlns="http://www.w3.org/2000/svg" viewBox="-1 -1 2 2"><?x ><img src=x onerror=alert(1)><?x?><text>safe</text></svg>'],
            'nested and adjacent instructions' => [DOMSanitizer::SVG, '<svg xmlns="http://www.w3.org/2000/svg"><g><?x one?><?x two?><text>safe</text></g></svg>'],
            'document-level instructions' => [DOMSanitizer::SVG, '<?xml version="1.0"?><?xml-stylesheet href="evil.css"?><svg xmlns="http://www.w3.org/2000/svg"><text>safe</text></svg><?x after?>'],
            'PHP option cannot retain instructions' => [DOMSanitizer::SVG, '<svg xmlns="http://www.w3.org/2000/svg"><?php echo 1; ?><text>safe</text></svg>'],
            'MathML' => [DOMSanitizer::MATHML, '<math xmlns="http://www.w3.org/1998/Math/MathML"><?x ><img src=x onerror=alert(1)><?x?><mi>safe</mi></math>'],
            'HTML' => [DOMSanitizer::HTML, '<div><?x ignored?><span>safe</span></div>'],
        ];
    }

    /** @dataProvider cdataProvider */
    public function testCdataBecomesEscapedText(string $input): void
    {
        $output = (new DOMSanitizer(DOMSanitizer::SVG))->sanitize($input);
        $this->assertStringNotContainsString('<![CDATA[', $output);
        $this->assertStringNotContainsString('<img', $output);
        $this->assertStringContainsString('&lt;img', $output);
    }

    public static function cdataProvider(): array
    {
        return [
            'HTML integration point' => ['<svg xmlns="http://www.w3.org/2000/svg"><desc><![CDATA[ ><img src=x onerror=alert(1)> ]]></desc></svg>'],
            'HTML font breakout' => ['<svg xmlns="http://www.w3.org/2000/svg"><font color="red"/><![CDATA[ ><img src=x onerror=alert(1)> ]]></svg>'],
            'adjacent text and CDATA' => ['<svg xmlns="http://www.w3.org/2000/svg"><text>before<![CDATA[<img>]]><![CDATA[<img>]]>after</text></svg>'],
        ];
    }

    public function testSafeCdataContentIsPreserved(): void
    {
        $input = '<svg xmlns="http://www.w3.org/2000/svg"><style><![CDATA[.safe { fill: red; }]]></style><text><![CDATA[A < B & C]]></text></svg>';
        $output = (new DOMSanitizer(DOMSanitizer::SVG))->sanitize($input);
        $document = new \DOMDocument();
        $this->assertTrue($document->loadXML($output));
        $this->assertSame('.safe { fill: red; }', $document->getElementsByTagName('style')->item(0)->textContent);
        $this->assertSame('A < B & C', $document->getElementsByTagName('text')->item(0)->textContent);
    }

    public function testCommentsCannotHideHtmlMarkup(): void
    {
        $input = '<svg xmlns="http://www.w3.org/2000/svg"><!--><img src=x onerror=alert(1)><!--><text>safe</text></svg>';
        $output = (new DOMSanitizer(DOMSanitizer::SVG))->sanitize($input);
        $this->assertStringNotContainsString('<!--', $output);
        $this->assertStringNotContainsString('<img', $output);
        $this->assertStringContainsString('safe', $output);
    }

    /** @dataProvider dangerousAnimationProvider */
    public function testDangerousAnimationIsRemoved(int $mode, string $tag, string $target, string $values, bool $stripLinks): void
    {
        $sanitizer = new DOMSanitizer($mode);
        if ($stripLinks) {
            // Grav strips the static link, but animation can recreate it.
            $sanitizer->addDisallowedAttributes(['href', 'xlink:href']);
        }
        $input = '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" xmlns:alias="http://www.w3.org/1999/xlink"><a href="#safe"><text>safe</text><' . $tag . ' attributeName="' . $target . '" type="invalid" values="' . $values . '" begin="0s" dur="0.1s" fill="freeze"/></a></svg>';
        $output = $sanitizer->sanitize($input);
        $this->assertStringNotContainsString('<' . strtolower($tag), strtolower($output));
        $this->assertStringContainsString('<text>safe</text>', $output);
    }

    public static function dangerousAnimationProvider(): array
    {
        $cases = [];
        foreach ([DOMSanitizer::SVG, DOMSanitizer::HTML] as $mode) {
            foreach (['animateTransform', 'animateColor', 'animateMotion'] as $tag) {
                foreach (['href', 'xlink:href', 'alias:href', ' HREF ', '&#x68;ref', 'src', 'srcset', 'action', 'poster', 'cite', 'background', 'style', 'onload', 'xmlns'] as $target) {
                    $cases["$mode/$tag/$target"] = [$mode, $tag, $target, "XXX;javascript:alert(1)//", false];
                }
            }
            $cases["$mode/Grav"] = [$mode, 'animateTransform', 'href', "XXX;javascript:alert(1)//", true];
            $cases["$mode/fragment URL"] = [$mode, 'animateTransform', 'href', '#one;#two', false];
        }
        return $cases;
    }

    /** @dataProvider safeAnimationProvider */
    public function testSafeAnimationsArePreserved(int $mode, string $animation): void
    {
        $input = '<svg xmlns="http://www.w3.org/2000/svg"><g>' . $animation . '<text>safe</text></g></svg>';
        $output = (new DOMSanitizer($mode))->sanitize($input);
        $this->assertStringContainsString('values=', $output);
        $this->assertStringContainsString('<' . strtolower(explode(' ', substr($animation, 1))[0]), strtolower($output));
    }

    public static function safeAnimationProvider(): array
    {
        $cases = [];
        foreach ([DOMSanitizer::SVG, DOMSanitizer::HTML] as $mode) {
            foreach (['transform', 'gradientTransform', 'patternTransform'] as $target) {
                $cases["$mode/$target"] = [$mode, '<animateTransform attributeName="' . $target . '" type="rotate" values="0;360" dur="1s"/>'];
            }
            $cases["$mode/color"] = [$mode, '<animateColor attributeName="fill" values="red;blue" dur="1s"/>'];
            $cases["$mode/motion"] = [$mode, '<animateMotion values="0,0;10,10" dur="1s"/>'];
        }
        return $cases;
    }

    /** @dataProvider cssEscapeProvider */
    public function testCssEscapesCannotHideExternalResources(int $mode, string $input): void
    {
        $output = (new DOMSanitizer($mode))->sanitize($input);
        $this->assertStringNotContainsString('attacker.example', $output);
    }

    public static function cssEscapeProvider(): array
    {
        $url = 'https://attacker.example/x.png';
        $style = static function (string $css): array {
            return [DOMSanitizer::HTML, '<style>' . $css . '</style>'];
        };
        return [
            // GHSA-94fv-h7hv-365q: a backslash-newline inside a string is a line continuation.
            'line continuation (LF)' => $style("*{background:url(\"\\\n$url\")}"),
            'line continuation (CRLF)' => $style("*{background:url('\\\r\n$url')}"),
            'line continuation (CR)' => $style("*{background:url('\\\r$url')}"),
            'line continuation in @import' => $style("@import \"\\\n$url\";"),
            'line continuation in style attribute' => [DOMSanitizer::HTML, "<p style=\"background:url('\\\n$url')\">x</p>"],
            'line continuation in presentation attribute' => [DOMSanitizer::HTML, "<svg xmlns=\"http://www.w3.org/2000/svg\"><rect fill=\"url('\\\n$url')\"/></svg>"],
            // A decoded /* is never a comment to the browser, so it cannot hide what follows.
            'decoded comment opener' => $style("\\2f\\2a{}*{background:url($url)}"),
            // A decoded quote or paren is never syntax, so it cannot end a string or declaration.
            'hex-escaped quote' => $style("*{a:\\22;background:image-set(\"$url\" 1x);b:\\22}"),
            'char-escaped quote' => $style("*{a:\\\";background:image-set(\"$url\" 1x);b:\\\"}"),
            'escaped paren' => $style("*{a:\\28;--x:\"$url\"}"),
            'escaped semicolon' => $style("*{--x\\3b:\"$url\"}"),
            // The URL parser reads a backslash as a slash.
            'escaped backslash' => $style('*{background:url("/\\\\attacker.example/x.png")}'),
            'hex-escaped backslashes' => $style('*{background:url("\\5c\\5c attacker.example/x.png")}'),
            // The URL parser drops tabs and newlines, and trims leading control characters.
            'raw tab in scheme' => $style("*{background:url(\"ht\ttps://attacker.example/x.png\")}"),
            'escaped tab in scheme' => $style('*{background:url("ht\\9tps://attacker.example/x.png")}'),
            'leading control character' => $style("*{background:url(\"\\1 $url\")}"),
            // An unescaped newline ends a string, so what follows is live CSS again.
            'unterminated string' => $style("*{a:\"x\n;b:image-set(/*\"*/\"$url\" 1x)}"),
        ];
    }

    /** @dataProvider safeCssProvider */
    public function testSafeCssEscapesArePreserved(string $css): void
    {
        $output = (new DOMSanitizer(DOMSanitizer::HTML))->sanitize('<style>' . $css . '</style>');
        $this->assertStringContainsString('<style>', $output);
    }

    public static function safeCssProvider(): array
    {
        return [
            'unicode escape in content' => ['a::before{content:"\\201C"}'],
            'line continuation in content' => ["a::before{content:\"one \\\ntwo\"}"],
            'escaped quote in content' => ['a::before{content:"say \\"hi\\""}'],
            'fragment url' => ['rect{fill:url(#gradient)}'],
            'relative url' => ["p{background:url('img/\\\na.png')}"],
            'multi-line rules' => ["p {\r\n\tcolor: red;\n}\n"],
        ];
    }

    /** @dataProvider foreignStyleMarkupProvider */
    public function testMarkupInForeignStyleIsRemoved(string $input): void
    {
        $output = (new DOMSanitizer(DOMSanitizer::HTML))->sanitize($input);
        $this->assertStringNotContainsString('onerror', $output);
    }

    public static function foreignStyleMarkupProvider(): array
    {
        // GHSA-g55m-q82j-v95j
        return [
            'reported SVG' => ['<svg><style><img src=x onerror="alert(1)"></style></svg>'],
            'reported MathML' => ['<math><style><img src=x onerror="alert(1)"></style></math>'],
            'nested in SVG group' => ['<svg><g><style><img src=x onerror="alert(1)"></style></g></svg>'],
            'uppercase tag' => ['<SVG><STYLE><IMG SRC=x ONERROR="alert(1)"></STYLE></SVG>'],
            'closing style inside comment' => ['<svg><style><!--</style><img src=x onerror="alert(1)">--></style></svg>'],
        ];
    }

    public function testSafeForeignStyleIsPreserved(): void
    {
        $output = (new DOMSanitizer(DOMSanitizer::HTML))->sanitize('<svg><style>.a{fill:red} @media (width < 600px){.a{fill:blue}}</style></svg>');
        $this->assertStringContainsString('<style>.a{fill:red} @media (width < 600px){.a{fill:blue}}</style>', $output);
    }

    public function testHtmlStyleWithMarkupIsPreserved(): void
    {
        // Outside foreign content both parsers keep <style> as raw text.
        $output = (new DOMSanitizer(DOMSanitizer::HTML))->sanitize('<div><style>a::before{content:"<b>"}</style></div>');
        $this->assertStringContainsString('content:"<b>"', $output);
    }

    /** @dataProvider addedUrlAttributeProvider */
    public function testAddedUrlAttributesAreSchemeChecked(string $attr, string $input): void
    {
        $sanitizer = new DOMSanitizer(DOMSanitizer::HTML);
        $sanitizer->addAllowedAttributes([$attr]);
        $sanitizer->addAllowedTags(['object']);
        $output = $sanitizer->sanitize($input);
        $this->assertStringNotContainsString(' ' . $attr . '=', $output);
    }

    public static function addedUrlAttributeProvider(): array
    {
        return [
            'formaction javascript' => ['formaction', '<form><button formaction="javascript:alert(1)" type="submit">go</button></form>'],
            'formaction tab-split scheme' => ['formaction', "<form><button formaction=\"java\tscript:alert(1)\">go</button></form>"],
            'formaction html data url' => ['formaction', '<form><input type="submit" formaction="data:text/html,x"></form>'],
            'object data javascript' => ['data', '<object data="javascript:alert(1)"></object>'],
        ];
    }

    public function testAddedFormactionKeepsSafeUrl(): void
    {
        $sanitizer = new DOMSanitizer(DOMSanitizer::HTML);
        $sanitizer->addAllowedAttributes(['formaction']);
        $output = $sanitizer->sanitize('<form><button formaction="/save" type="submit">go</button></form>');
        $this->assertStringContainsString('formaction="/save"', $output);
    }

    public function testSrcdocIsRemovedEvenWhenAllowed(): void
    {
        $sanitizer = new DOMSanitizer(DOMSanitizer::HTML);
        $sanitizer->addAllowedAttributes(['srcdoc']);
        $sanitizer->addAllowedTags(['iframe']);
        $output = $sanitizer->sanitize('<iframe srcdoc="<img src=x onerror=alert(1)>"></iframe>');
        $this->assertStringNotContainsString('srcdoc', $output);
        $this->assertStringContainsString('<iframe', $output);
    }

    /** @dataProvider animationTargetProvider */
    public function testAnimationCannotTargetAddedAttributes(string $target): void
    {
        $output = (new DOMSanitizer(DOMSanitizer::SVG))->sanitize('<svg><a><animateTransform attributeName="' . $target . '" values="javascript:alert(1)"/></a></svg>');
        $this->assertStringNotContainsString('animate', strtolower($output));
    }

    public static function animationTargetProvider(): array
    {
        return [['formaction'], ['srcdoc'], ['data']];
    }

    /** @dataProvider commentInUrlAttributeProvider */
    public function testCommentInsideUrlAttributeCannotFormScheme(string $input, string $expected): void
    {
        $output = (new DOMSanitizer(DOMSanitizer::HTML))->sanitize($input);
        $this->assertSame($expected, $output);
    }

    public static function commentInUrlAttributeProvider(): array
    {
        // A comment inside a URL attribute is written out as is, so it is removed
        // before the scheme checks rather than after them.
        return [
            'href' => ['<a href="java<!---->script:alert(1)">x</a>', '<a>x</a>'],
            'comment with text' => ['<a href="java<!--x-->script:alert(1)">x</a>', '<a>x</a>'],
            'single quotes' => ["<a href='java<!---->script:alert(1)'>x</a>", '<a>x</a>'],
            'leading space' => ['<a href=" java<!---->script:alert(1)">x</a>', '<a>x</a>'],
            'mixed case' => ['<a href="JaVa<!---->ScRiPt:alert(1)">x</a>', '<a>x</a>'],
            'form action' => ['<form action="java<!---->script:alert(1)"><button>go</button></form>', '<form><button>go</button></form>'],
            'data URL' => ['<a href="da<!---->ta:text/html,x">x</a>', '<a>x</a>'],
            'nested comments' => ['<a href="java<!--<!---->-->script:alert(1)">x</a>', '<a href="java--&gt;script:alert(1)">x</a>'],
            'comment completed by removal' => ['<a href="java<!-<!---->-->script:alert(1)">x</a>', '<a href="java<!--->script:alert(1)">x</a>'],
            'ordinary link' => ['<a href="https://example.com/<!--c-->path">x</a>', '<a href="https://example.com/path">x</a>'],
            'ampersand kept' => ['<a href="https://example.com/?a=1<!---->&amp;b=2">x</a>', '<a href="https://example.com/?a=1&amp;b=2">x</a>'],
        ];
    }

    /** @dataProvider outputRewriteProvider */
    public function testOutputIsNotRewrittenAfterTheChecks(int $mode, string $input): void
    {
        $output = (new DOMSanitizer($mode))->sanitize($input);

        // Parse the output as a page that inlines it would, and look for handlers.
        $document = new \DOMDocument();
        @$document->loadHTML('<!doctype html><body>' . $output . '</body>');
        foreach ($document->getElementsByTagName('*') as $element) {
            foreach ($element->attributes as $attribute) {
                $this->assertStringStartsNotWith('on', strtolower($attribute->name), $output);
            }
        }
    }

    public static function outputRewriteProvider(): array
    {
        // Newer libxml2 releases write `<` unescaped in href, so the tag and
        // declaration cases only reproduce there.
        return [
            'inert data URL, then text' => [DOMSanitizer::HTML, '<p><a href="data:image/png,x">t</a>onload" autofocus tabindex=1 onfocus=alert(1) x=<b>y</b></p>'],
            'inert data URL on img' => [DOMSanitizer::HTML, '<p><img src="data:image/png,x">onload" src=x onerror=alert(1) x=<b>y</b></p>'],
            'body tag in href' => [DOMSanitizer::HTML, '<p><a href="<body">x</a>" autofocus tabindex=2 onfocus=alert(1) x=<b>y</b></p>'],
            'html tag in href' => [DOMSanitizer::HTML, '<p><a href="</html>">x</a>" autofocus onfocus=alert(1) x=<b>y</b></p>'],
            'XML declaration in href' => [DOMSanitizer::HTML, '<a href="<?xml">x</a><style>?>"><img src=x onerror=alert(1)></style>'],
            'javascript text after a link' => [DOMSanitizer::HTML, '<p><a href="https://example.com/">x</a> src="javascript:" onerror=alert(1) x=<b>y</b></p>'],
            'SVG inert data URL, then text' => [DOMSanitizer::SVG, '<svg xmlns="http://www.w3.org/2000/svg"><image href="data:image/png,x"/>onload" href="x" onerror=alert(1) z=<g/></svg>'],
        ];
    }

    public function testInertDataUrlIsKept(): void
    {
        $output = (new DOMSanitizer(DOMSanitizer::HTML))->sanitize('<p><a href="data:image/png,x">t</a> onload text</p>');
        $this->assertSame('<p><a href="data:image/png,x">t</a> onload text</p>', $output);
    }

    public function testHtmlWrapperIsRemovedFromSvgOutput(): void
    {
        $output = (new DOMSanitizer(DOMSanitizer::SVG))->sanitize('<svg xmlns="http://www.w3.org/2000/svg"><body><g/></body></svg>');
        $this->assertSame('<svg xmlns="http://www.w3.org/2000/svg"><g/></svg>', $output);
    }

    public function testXmlDeclarationCanBeKept(): void
    {
        $output = (new DOMSanitizer(DOMSanitizer::SVG))->sanitize('<svg xmlns="http://www.w3.org/2000/svg"><g/></svg>', ['remove-xml-tags' => false]);
        $this->assertSame('<?xml version="1.0" encoding="UTF-8"?><svg xmlns="http://www.w3.org/2000/svg"><g/></svg>', $output);
    }

    /** @dataProvider foreignStyleReferenceProvider */
    public function testCharacterReferencesInForeignStyleAreRemoved(string $input): void
    {
        $output = (new DOMSanitizer(DOMSanitizer::HTML))->sanitize($input);
        $this->assertStringNotContainsString('<style', $output);
    }

    public static function foreignStyleReferenceProvider(): array
    {
        return [
            'import' => ['<svg><style>@&#105;mport "&sol;&sol;evil.example/x.css";</style></svg>'],
            'url' => ['<svg><style>p{background:url(&sol;&sol;evil.example/x.png)}</style></svg>'],
            'hex reference' => ['<svg><style>input[value^=s]{background:url(&#x2f;/evil.example/leak)}</style></svg>'],
            'reference without semicolon' => ['<svg><style>@&#105mport "//evil.example/x.css";</style></svg>'],
            'MathML' => ['<math><style>@&#105;mport "//evil.example/x.css";</style></math>'],
        ];
    }

    public function testCssNestingInForeignStyleIsPreserved(): void
    {
        $output = (new DOMSanitizer(DOMSanitizer::HTML))->sanitize('<svg><style>.a{fill:red;&:hover{fill:blue}}</style></svg>');
        $this->assertStringContainsString('<style>.a{fill:red;&:hover{fill:blue}}</style>', $output);
    }

    public function testReferenceInHtmlStyleIsPreserved(): void
    {
        // Outside foreign content the browser does not decode references in <style>.
        $output = (new DOMSanitizer(DOMSanitizer::HTML))->sanitize('<div><style>a::after{content:"&amp;"}</style></div>');
        $this->assertStringContainsString('content:"&amp;"', $output);
    }

    /** @dataProvider presentationAttributeResourceProvider */
    public function testPresentationAttributesCannotLoadExternalResources(int $mode, string $input): void
    {
        $output = (new DOMSanitizer($mode))->sanitize($input);
        $this->assertStringNotContainsString('evil.example', $output);
    }

    public static function presentationAttributeResourceProvider(): array
    {
        return [
            'mask image-set, HTML' => [DOMSanitizer::HTML, '<svg><rect mask="image-set(\'https://evil.example/x.png\' 1x)"/></svg>'],
            'mask image-set, SVG' => [DOMSanitizer::SVG, '<svg xmlns="http://www.w3.org/2000/svg"><rect mask="image-set(\'https://evil.example/x.png\' 1x)"/></svg>'],
            'filter cross-fade' => [DOMSanitizer::SVG, '<svg xmlns="http://www.w3.org/2000/svg"><rect filter="cross-fade(\'//evil.example/x.png\', red)"/></svg>'],
            'url without slashes' => [DOMSanitizer::HTML, '<svg><rect mask="url(http:evil.example/x.png)"/></svg>'],
            'https without slashes' => [DOMSanitizer::SVG, '<svg xmlns="http://www.w3.org/2000/svg"><rect fill="url(https:evil.example/x.svg#p)"/></svg>'],
            '@property initial-value' => [DOMSanitizer::HTML, '<style>@property --x{syntax:"<string>";inherits:false;initial-value:"https://evil.example/x.png";} div{background-image:image-set(var(--x) 1x)}</style><div>x</div>'],
            '@property, protocol-relative' => [DOMSanitizer::HTML, '<style>@property --y{syntax:\'*\';inherits:false;initial-value:\'//evil.example/x.png\'} p{background:image-set(var(--y) 1x)}</style><p>x</p>'],
        ];
    }

    public function testSafePresentationAttributesArePreserved(): void
    {
        $output = (new DOMSanitizer(DOMSanitizer::SVG))->sanitize('<svg xmlns="http://www.w3.org/2000/svg"><rect mask="url(#m)" fill="url(#g)" filter="url(#f)"/></svg>');
        $this->assertSame('<svg xmlns="http://www.w3.org/2000/svg"><rect mask="url(#m)" fill="url(#g)" filter="url(#f)"/></svg>', $output);

        $output = (new DOMSanitizer(DOMSanitizer::HTML))->sanitize('<style>@property --c{syntax:"<color>";inherits:false;initial-value:red}</style><p>x</p>');
        $this->assertStringContainsString('initial-value:red', $output);
    }

    /** @dataProvider namespaceDeclarationProvider */
    public function testNamespaceDeclarationsAreWrittenEscaped(int $mode, string $input): void
    {
        $output = (new DOMSanitizer($mode))->sanitize($input);
        // Depending on the libxml release the element is removed or its value is
        // escaped; either way no tag may appear inside an attribute value.
        $this->assertStringNotContainsString('<img', $output);
        $this->assertStringContainsString('kept', $output);
    }

    public static function namespaceDeclarationProvider(): array
    {
        $svg = '<svg xmlns="http://www.w3.org/2000/svg"><text>kept</text><desc>%s</desc></svg>';
        $math = '<math xmlns="http://www.w3.org/1998/Math/MathML"><mtext>kept</mtext>%s</math>';

        return [
            'prefixed' => [DOMSanitizer::SVG, sprintf($svg, '<title><g xmlns:x="&lt;/title&gt;&lt;img src=x&gt;"/></title>')],
            'default' => [DOMSanitizer::SVG, sprintf($svg, '<title><g xmlns="&lt;/title&gt;&lt;img src=x&gt;"/></title>')],
            'used by an attribute' => [DOMSanitizer::SVG, sprintf($svg, '<title><g xmlns:x="&lt;/title&gt;&lt;img src=x&gt;" x:fill="red"/></title>')],
            'inside style' => [DOMSanitizer::SVG, sprintf($svg, '<style><g xmlns:x="&lt;/style&gt;&lt;img src=x&gt;"/></style>')],
            'on a wrapper tag' => [DOMSanitizer::SVG, sprintf($svg, '<title><body xmlns:x="&lt;/title&gt;&lt;img src=x&gt;"><g/></body></title>')],
            'redeclared by a child' => [DOMSanitizer::SVG, sprintf($svg, '<title><g xmlns:x="&lt;/title&gt;&lt;img src=x&gt;"><g xmlns:x="urn:y"/></g></title>')],
            'MathML' => [DOMSanitizer::MATHML, sprintf($math, '<mi xmlns:x="&lt;img src=x&gt;"/>')],
        ];
    }

    public function testOrdinaryNamespaceDeclarationsArePreserved(): void
    {
        $input = '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" xmlns:e="http://example.com/?a=1&amp;b=2"><a xlink:href="#a"><text>x</text></a><rect id="a&lt;b&gt;c"/></svg>';
        $output = (new DOMSanitizer(DOMSanitizer::SVG))->sanitize($input);
        $this->assertStringContainsString('xmlns:xlink="http://www.w3.org/1999/xlink"', $output);
        $this->assertStringContainsString('xmlns:e="http://example.com/', $output);
        $this->assertStringContainsString('<a xlink:href="#a"><text>x</text></a>', $output);
        $this->assertStringContainsString('<rect id="a&lt;b&gt;c"/>', $output);
    }
}
