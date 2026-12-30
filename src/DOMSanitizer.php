<?php

/**
 * @package    Rhukster\DomSanitizer
 *
 * @copyright  Copyright (c) Andy Miller. All rights reserved.
 * @license    MIT License; see LICENSE file for details.
 */

namespace Rhukster\DomSanitizer;

class DOMSanitizer
{
    const HTML = 1;
    const SVG = 2;
    const MATHML = 3;

    // Quotes inside url() are optional per CSS Values 4 §4.4, and `data:` is
    // as much a resource load as http:. Requiring a quote here let
    // `url(//evil.example/x)` through on every attribute. (GHSA-jfrr-ch68-f2w9)
    // The slashes after a scheme are optional too: the URL parser resolves
    // `http:host/x` on an https page to `http://host/x`, so the scheme alone is
    // matched, as in CSS_EXTERNAL_SCHEME.
    const EXTERNAL_URL = "/url\s*\(\s*[\"']?[\\x00-\\x20]*(ftp:|https?:|\/\/|data:)/i";
    // JAVASCRIPT_ATTR, SNEAKY_ONLOAD, SNEAKY_DATA_URL, HTML_TAGS and XML_TAGS are
    // no longer applied to the output; see regexCleaning() and saveDocument().
    // They are kept so code that refers to them keeps working.
    const JAVASCRIPT_ATTR = "/(\s(?:href|xlink\:href|action|formaction|cite|poster|src|srcset|background|data|codebase|ping)\s*=\s*\"javascript:.*?\")/i";
    const SNEAKY_ONLOAD = "/(\s(?:href|xlink\:href|action|formaction|cite|poster|src|srcset|background|data|codebase|ping)\s*=\s*\"data:.*onload.*?\")/i";
    // Belt-and-braces for the post-serialization pass: any `data:` URL attribute
    // whose declared MIME is not an inert image type is stripped, mirroring the
    // scheme-level policy in isDangerousUrl(). (GHSA-wcj2-r6vg-rm97, GHSA-mrpv-6x26-mf6c)
    const SNEAKY_DATA_URL = "/(\s(?:href|xlink\:href|action|formaction|cite|poster|src|srcset|background|data|codebase|ping)\s*=\s*\"data:(?!image\/(?:png|jpe?g|gif|webp|bmp|x-icon|vnd\.microsoft\.icon)[;,])[^\"]*\")/i";
    const NAMESPACE_TAGS = '/xmlns[^=]*="[^"]*"/i';
    const HTML_TAGS = "~<(?:!DOCTYPE|/?(?:html|body))[^>]*>\s*~i";
    const PHP_TAGS = '/<\?(=|php)(.+?)\?>/i';
    const XML_TAGS = '/<\?xml.*\?>/i';
    const WHITESPACE_FROM = ['/\>[^\S ]+/s', '/[^\S ]+\</s', '/(\s)+/s', '/> </s'];
    const WHITESPACE_TO =  ['>', '<', '\\1', '><'];
    const HTML_COMMENTS = '/<!--.*?-->/s';
    // An unterminated `/*` runs to end-of-input in CSS, so the closer is optional.
    const CSS_COMMENTS = '~/\*.*?(?:\*/|$)~s';
    // Schemes that make the browser fetch something off-origin.
    const CSS_EXTERNAL_SCHEME = '(?:https?:|ftp:|\/\/|data:)';

    private static $root = ['html', 'body'];
    private static $html = ['a', 'abbr', 'acronym', 'address', 'area', 'article', 'aside', 'audio', 'b', 'bdi', 'bdo', 'big', 'blink', 'blockquote', 'body', 'br', 'button', 'canvas', 'caption', 'center', 'cite', 'code', 'col', 'colgroup', 'content', 'data', 'datalist', 'dd', 'decorator', 'del', 'details', 'dfn', 'dialog', 'dir', 'div', 'dl', 'dt', 'element', 'em', 'fieldset', 'figcaption', 'figure', 'font', 'footer', 'form', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'head', 'header', 'hgroup', 'hr', 'html', 'i', 'img', 'input', 'ins', 'kbd', 'label', 'legend', 'li', 'main', 'map', 'mark', 'marquee', 'menu', 'menuitem', 'meter', 'nav', 'nobr', 'ol', 'optgroup', 'option', 'output', 'p', 'picture', 'pre', 'progress', 'q', 'rp', 'rt', 'ruby', 's', 'samp', 'section', 'select', 'shadow', 'small', 'source', 'spacer', 'span', 'strike', 'strong', 'style', 'sub', 'summary', 'sup', 'table', 'tbody', 'td', 'template', 'textarea', 'tfoot', 'th', 'thead', 'time', 'tr', 'track', 'tt', 'u', 'ul', 'var', 'video', 'wbr'];
    private static $svg = ['svg', 'a', 'altglyph', 'altglyphdef', 'altglyphitem', 'animatecolor', 'animatemotion', 'animatetransform', 'circle', 'clippath', 'defs', 'desc', 'ellipse', 'filter', 'font', 'g', 'glyph', 'glyphref', 'hkern', 'image', 'line', 'lineargradient', 'marker', 'mask', 'metadata', 'mpath', 'path', 'pattern', 'polygon', 'polyline', 'radialgradient', 'rect', 'stop', 'style', 'switch', 'symbol', 'text', 'textpath', 'title', 'tref', 'tspan', 'view', 'vkern'];
    private static $svg_filters = ['feblend', 'fecolormatrix', 'fecomponenttransfer', 'fecomposite', 'feconvolvematrix', 'fediffuselighting', 'fedisplacementmap', 'fedistantlight', 'feflood', 'fefunca', 'fefuncb', 'fefuncg', 'fefuncr', 'fegaussianblur', 'femerge', 'femergenode', 'femorphology', 'feoffset', 'fepointlight', 'fespecularlighting', 'fespotlight', 'fetile', 'feturbulence'];
    private static $svg_disallowed = ['animate', 'color-profile', 'cursor', 'discard', 'fedropshadow', 'feimage', 'font-face', 'font-face-format', 'font-face-name', 'font-face-src', 'font-face-uri', 'foreignobject', 'hatch', 'hatchpath', 'mesh', 'meshgradient', 'meshpatch', 'meshrow', 'missing-glyph', 'script', 'set', 'solidcolor', 'unknown', 'use'];
    private static $math_ml = ['math', 'menclose', 'merror', 'mfenced', 'mfrac', 'mglyph', 'mi', 'mlabeledtr', 'mmultiscripts', 'mn', 'mo', 'mover', 'mpadded', 'mphantom', 'mroot', 'mrow', 'ms', 'mspace', 'msqrt', 'mstyle', 'msub', 'msup', 'msubsup', 'mtable', 'mtd', 'mtext', 'mtr', 'munder', 'munderover'];
    private static $math_ml_disallowed = ['maction', 'maligngroup', 'malignmark', 'mlongdiv', 'mscarries', 'mscarry', 'msgroup', 'mstack', 'msline', 'msrow', 'semantics', 'annotation', 'annotation-xml', 'mprescripts', 'none'];
    private static $html_attr = ['accept', 'action', 'align', 'alt', 'autocapitalize', 'autocomplete', 'autopictureinpicture', 'autoplay', 'background', 'bgcolor', 'border', 'capture', 'cellpadding', 'cellspacing', 'checked', 'cite', 'class', 'clear', 'color', 'cols', 'colspan', 'controls', 'controlslist', 'coords', 'crossorigin', 'datetime', 'decoding', 'default', 'dir', 'disabled', 'disablepictureinpicture', 'disableremoteplayback', 'download', 'draggable', 'enctype', 'enterkeyhint', 'face', 'for', 'headers', 'height', 'hidden', 'high', 'href', 'hreflang', 'id', 'inputmode', 'integrity', 'ismap', 'kind', 'label', 'lang', 'list', 'loading', 'loop', 'low', 'max', 'maxlength', 'media', 'method', 'min', 'minlength', 'multiple', 'muted', 'name', 'noshade', 'novalidate', 'nowrap', 'open', 'optimum', 'pattern', 'placeholder', 'playsinline', 'poster', 'preload', 'pubdate', 'radiogroup', 'readonly', 'rel', 'required', 'rev', 'reversed', 'role', 'rows', 'rowspan', 'spellcheck', 'scope', 'selected', 'shape', 'size', 'sizes', 'span', 'srclang', 'start', 'src', 'srcset', 'step', 'style', 'summary', 'tabindex', 'title', 'translate', 'type', 'usemap', 'valign', 'value', 'width', 'xmlns', 'slot'];
    private static $svg_attr = ['accent-height', 'accumulate', 'additive', 'alignment-baseline', 'ascent', 'attributename', 'attributetype', 'azimuth', 'basefrequency', 'baseline-shift', 'begin', 'bias', 'by', 'class', 'clip', 'clippathunits', 'clip-path', 'clip-rule', 'color', 'color-interpolation', 'color-interpolation-filters', 'color-profile', 'color-rendering', 'cx', 'cy', 'd', 'dx', 'dy', 'diffuseconstant', 'direction', 'display', 'divisor', 'dur', 'edgemode', 'elevation', 'end', 'fill', 'fill-opacity', 'fill-rule', 'filter', 'filterunits', 'flood-color', 'flood-opacity', 'font-family', 'font-size', 'font-size-adjust', 'font-stretch', 'font-style', 'font-variant', 'font-weight', 'fx', 'fy', 'g1', 'g2', 'glyph-name', 'glyphref', 'gradientunits', 'gradienttransform', 'height', 'href', 'id', 'image-rendering', 'in', 'in2', 'k', 'k1', 'k2', 'k3', 'k4', 'kerning', 'keypoints', 'keysplines', 'keytimes', 'lang', 'lengthadjust', 'letter-spacing', 'kernelmatrix', 'kernelunitlength', 'lighting-color', 'local', 'marker-end', 'marker-mid', 'marker-start', 'markerheight', 'markerunits', 'markerwidth', 'maskcontentunits', 'maskunits', 'max', 'mask', 'media', 'method', 'mode', 'min', 'name', 'numoctaves', 'offset', 'operator', 'opacity', 'order', 'orient', 'orientation', 'origin', 'overflow', 'paint-order', 'path', 'pathlength', 'patterncontentunits', 'patterntransform', 'patternunits', 'points', 'preservealpha', 'preserveaspectratio', 'primitiveunits', 'r', 'rx', 'ry', 'radius', 'refx', 'refy', 'repeatcount', 'repeatdur', 'restart', 'result', 'rotate', 'scale', 'seed', 'shape-rendering', 'specularconstant', 'specularexponent', 'spreadmethod', 'startoffset', 'stddeviation', 'stitchtiles', 'stop-color', 'stop-opacity', 'stroke-dasharray', 'stroke-dashoffset', 'stroke-linecap', 'stroke-linejoin', 'stroke-miterlimit', 'stroke-opacity', 'stroke', 'stroke-width', 'style', 'surfacescale', 'systemlanguage', 'tabindex', 'targetx', 'targety', 'transform', 'text-anchor', 'text-decoration', 'text-rendering', 'textlength', 'type', 'u1', 'u2', 'unicode', 'values', 'viewbox', 'visibility', 'version', 'vert-adv-y', 'vert-origin-x', 'vert-origin-y', 'width', 'word-spacing', 'wrap', 'writing-mode', 'xchannelselector', 'ychannelselector', 'x', 'x1', 'x2', 'xmlns', 'xlink:href', 'y', 'y1', 'y2', 'z', 'zoomandpan'];
    private static $math_ml_attr = ['accent', 'accentunder', 'align', 'bevelled', 'close', 'columnsalign', 'columnlines', 'columnspan', 'denomalign', 'depth', 'dir', 'display', 'displaystyle', 'encoding', 'fence', 'frame', 'height', 'href', 'id', 'largeop', 'length', 'linethickness', 'lspace', 'lquote', 'mathbackground', 'mathcolor', 'mathsize', 'mathvariant', 'maxsize', 'minsize', 'movablelimits', 'notation', 'numalign', 'open', 'rowalign', 'rowlines', 'rowspacing', 'rowspan', 'rspace', 'rquote', 'scriptlevel', 'scriptminsize', 'scriptsizemultiplier', 'selection', 'separator', 'separators', 'stretchy', 'subscriptshift', 'supscriptshift', 'symmetric', 'voffset', 'width', 'xmlns'];
    private static $special_cases = ['data-', 'aria-'];

    protected $document_type;

    protected $allowed_tags = [];
    protected $allowed_attributes = [];
    protected $disallowed_tags = [];
    protected $disallowed_attributes = [];

    protected $options = [
        'remove-namespaces' => false,
        'remove-php-tags' => true,
        'remove-html-tags' => true,
        'remove-xml-tags' => true,
        'compress-output' => true,
    ];

    /**
     * Constructor that takes an optional DOM type
     *
     * @param int $type The type of DOM you will be sanitizing HTML/SVG/MathML
     */
    public function __construct(int $type = self::HTML)
    {
        $this->document_type = $type;

        switch ($type) {
            case self::SVG:
                $this->allowed_tags = array_unique(array_merge(self::$root, self::$svg, self::$svg_filters));
                $this->allowed_attributes = self::$svg_attr;
                $this->disallowed_tags = self::$svg_disallowed;
                break;
            case self::MATHML:
                $this->allowed_tags = array_unique(array_merge(self::$root, self::$math_ml));
                $this->allowed_attributes = self::$math_ml_attr;
                $this->disallowed_tags = self::$math_ml_disallowed;
                break;
            default:
                $this->allowed_tags = array_unique(array_merge(self::$root, self::$html, self::$svg, self::$svg_filters, self::$math_ml));
                $this->allowed_attributes = array_unique(array_merge(self::$html_attr, self::$svg_attr, self::$math_ml_attr));
                $this->disallowed_tags = array_unique(array_merge(self::$svg_disallowed, self::$math_ml_disallowed));
        }
    }

    /**
     * Sanitize an HTML-style DOM string
     *
     * @param string $dom_content
     * @param array $options
     * @return string
     */
    public function sanitize(string $dom_content, array $options = []): string
    {
        $options = array_merge($this->options, $options);

        if ($options['remove-namespaces']) {
            $dom_content = preg_replace(self::NAMESPACE_TAGS, '', $dom_content);
        }

        if ($options['remove-php-tags']) {
            $dom_content = preg_replace(self::PHP_TAGS, '', $dom_content);
        }

        $document = $this->loadDocument($dom_content);
        $document->preserveWhiteSpace = false;
        $document->strictErrorChecking = false;
        $document->formatOutput = true;
        $this->sanitizeDocumentNodes($document);

        $tags = array_diff($this->allowed_tags, $this->disallowed_tags);
        $attributes = array_diff($this->allowed_attributes, $this->disallowed_attributes);
        $elements = $document->getElementsByTagName('*');

        for($i = $elements->length; --$i >= 0;) {
            $element = $elements->item($i);
            $tag_name = $element->tagName;
            $tag_name_lower = strtolower($tag_name);
            if(in_array($tag_name_lower, $tags)) {
                if ($this->hasUnescapedNamespace($element)) {
                    $element->parentNode->removeChild($element);
                    continue;
                }
                if ($this->hasDangerousAnimationTarget($element)) {
                    $element->parentNode->removeChild($element);
                    continue;
                }
                if ($tag_name_lower === 'style' && ($this->hasDangerousStyleContent($element->textContent) ||
                        $this->hasMarkupInForeignStyle($element))) {
                    $element->parentNode->removeChild($element);
                    continue;
                }
                for($j = $element->attributes->length; --$j >= 0;) {
                    $attr_name = $element->attributes->item($j)->name;
                    $attr_value = $this->stripAttributeComments($element->attributes->item($j));
                    $attr_prefix = $element->attributes->item($j)->prefix;
                    $attr_name_prefix = $attr_name;
                    if ($attr_prefix !== '') {
                        $attr_name_prefix = "$attr_prefix:$attr_name";
                    }
                    if ((!in_array(strtolower($attr_name_prefix), $attributes) && !$this->isSpecialCase($attr_name)) ||
                        in_array(strtolower($attr_name), self::ALWAYS_REMOVED_ATTRS, true) ||
                        $this->isExternalUrl($attr_value) ||
                        $this->isDangerousStyleAttribute($attr_name, $attr_value) ||
                        $this->isDangerousUrl($attr_name_prefix, $attr_value)) {
                        $attr_ns = $element->attributes->item($j)->namespaceURI;
                        $element->removeAttributeNS($attr_ns, $attr_name);
                    }
                }
            } else {
                $element->parentNode->removeChild($element);
            }
        }

        // Nothing below may change the markup the checks above passed: a regex on
        // the serialized string can't tell an attribute value from text. The
        // html/body wrappers and the XML declaration are therefore left out while
        // serializing, not cut out of the string afterwards.
        $output = $this->saveDocument($document, $options);

        $output = $this->regexCleaning($output);

        // Whitespace compression only removes or collapses whitespace. It never
        // adds or removes a quote or an angle bracket, so it cannot end an
        // attribute value or start a tag.
        if ($options['compress-output']) {
            $output = preg_replace(self::WHITESPACE_FROM, self::WHITESPACE_TO, $output);
        }

        return trim($output);
    }

    /**
     * XML processing instructions and comments can hide markup that becomes
     * active when SVG/MathML is embedded in HTML. CDATA has the same risk at
     * HTML integration points, so preserve its content as escaped text instead.
     * Walk all nodes, including siblings of the document element; the element
     * allow-list alone never visits these nodes. (GHSA-4hr3-f334-mcr4)
     */
    protected function sanitizeDocumentNodes(\DOMNode $node): void
    {
        for ($i = $node->childNodes->length; --$i >= 0;) {
            $child = $node->childNodes->item($i);
            if ($child->nodeType === XML_PI_NODE || $child->nodeType === XML_COMMENT_NODE) {
                $node->removeChild($child);
            } elseif ($child->nodeType === XML_CDATA_SECTION_NODE) {
                $node->replaceChild($child->ownerDocument->createTextNode($child->nodeValue), $child);
            } elseif ($child->hasChildNodes()) {
                $this->sanitizeDocumentNodes($child);
            }
        }
    }

    /**
     * Removes `<!-- ... -->` from an attribute's value and returns the value.
     *
     * The HTML serializer writes a comment inside a URL attribute out as it is, so
     * the value the checks see has to be the value that ends up in the output. A
     * comment can split a scheme (`java<!---->script:`), so it is removed here,
     * before the checks, and repeated until none is left, since removing one can
     * complete another.
     *
     * @param \DOMAttr $attr
     * @return string
     */
    protected function stripAttributeComments(\DOMAttr $attr): string
    {
        $value = $attr->textContent;
        if (strpos($value, '<!--') === false) {
            return $value;
        }

        do {
            $previous = $value;
            $value = (string)preg_replace(self::HTML_COMMENTS, '', $value);
        } while ($value !== $previous);

        // Replace the text node: assigning ->value would parse `&` as an entity reference.
        while ($attr->firstChild) {
            $attr->removeChild($attr->firstChild);
        }
        $attr->appendChild($attr->ownerDocument->createTextNode($value));

        return $value;
    }

    /**
     * Namespace declarations are not in DOMElement::$attributes, so the attribute
     * checks never see them, and some libxml releases write their values without
     * escaping `<` and `>`. Every other attribute value is escaped, so the tag on
     * its own has to hold exactly one of each. No valid namespace URI contains
     * either character.
     *
     * The tag is serialized from a shallow copy rather than read with XPath's
     * namespace axis, which takes quadratic time in the number of declarations.
     */
    protected function hasUnescapedNamespace(\DOMElement $element): bool
    {
        // The HTML parser has no namespace declarations; xmlns is an ordinary attribute.
        if ($this->document_type === self::HTML) {
            return false;
        }

        $tag = (string)$element->ownerDocument->saveXML($element->cloneNode(false));

        return substr_count($tag, '<') !== 1 || substr_count($tag, '>') !== 1;
    }

    /**
     * An animation can recreate a dangerous attribute after sanitization,
     * even when its static value was removed. WebKit allows animateTransform
     * to target href, despite the element's name. Reject the whole animation
     * independently of its values, timing, or tag. (GHSA-7x4f-fj83-6xfw)
     */
    protected function hasDangerousAnimationTarget(\DOMElement $element): bool
    {
        foreach ($element->attributes as $attribute) {
            if (strtolower($attribute->localName) !== 'attributename') {
                continue;
            }

            // Compare the local target name so xlink:href and namespace aliases
            // cannot bypass the policy. DOM parsing already decoded entities.
            $parts = explode(':', strtolower(trim($attribute->value)));
            $target = end($parts);
            if (in_array($target, self::URL_ATTRS, true) ||
                in_array($target, self::ALWAYS_REMOVED_ATTRS, true) ||
                $target === 'style' || $target === 'xmlns' ||
                $parts[0] === 'xmlns' || strncmp($target, 'on', 2) === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * libxml's HTML parser always treats <style> as raw text, and saveHTML()
     * writes that text back unescaped. A browser parses a <style> inside
     * <svg> or <math> as foreign content, so a tag in its text becomes a live
     * element (an <img> breaks out into HTML). Text that would tokenize as
     * markup there is rejected; a bare `<` such as `(width < 600px)` is still
     * plain text to the browser. (GHSA-g55m-q82j-v95j)
     *
     * Foreign content also decodes character references, which raw text never
     * does, so the browser's CSS parser would see text the CSS checks never saw.
     * Text that holds a reference is rejected too. A
     * reference can be written without its `;`, so any `&` followed by `#` or a
     * letter counts; CSS nesting's `&` is followed by neither.
     */
    protected function hasMarkupInForeignStyle(\DOMElement $element): bool
    {
        if ($this->document_type !== self::HTML || !preg_match('~<[a-z!/?]|&[#a-z]~i', $element->textContent)) {
            return false;
        }

        for ($node = $element->parentNode; $node instanceof \DOMElement; $node = $node->parentNode) {
            if (in_array(strtolower($node->localName), ['svg', 'math'], true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Add new additional supported tags
     *
     * @param array $allowed_tags
     */
    public function addAllowedTags(array $allowed_tags): void
    {
        $this->allowed_tags = array_unique(array_merge(array_map('strtolower', $allowed_tags), $this->allowed_tags));
    }

    /**
     * Add new additional supported attributes
     *
     * @param array $allowed_attributes
     */
    public function addAllowedAttributes(array $allowed_attributes): void
    {
        $this->allowed_attributes = array_unique(array_merge(array_map('strtolower', $allowed_attributes), $this->allowed_attributes));
    }

    /**
     * Add new additional unsupported tags
     *
     * @param array $disallowed_tags
     */
    public function addDisallowedTags(array $disallowed_tags): void
    {
        $this->disallowed_tags = array_unique(array_merge(array_map('strtolower', $disallowed_tags), $this->disallowed_tags));
    }

    /**
     * Add new additional unsupported attributes
     *
     * @param array $disallowed_attributes
     */
    public function addDisallowedAttributes(array $disallowed_attributes): void
    {
        $this->disallowed_attributes = array_unique(array_merge(array_map('strtolower', $disallowed_attributes), $this->disallowed_attributes));
    }

    /**
     * Get all the current allowed tags
     *
     * @return array|string[]
     */
    public function getAllowedTags(): array
    {
        return $this->allowed_tags;
    }

    /**
     * Sets the current allowed tags
     *
     * @param array|string[] $allowed_tags
     */
    public function setAllowedTags(array $allowed_tags): void
    {
        $this->allowed_tags = $allowed_tags;
    }

    /**
     * Get all the current allowed attributes
     *
     * @return array|string[]
     */
    public function getAllowedAttributes(): array
    {
        return $this->allowed_attributes;
    }

    /**
     * Sets the current allowed attributes
     *
     * @param array|string[] $allowed_attributes
     */
    public function setAllowedAttributes(array $allowed_attributes): void
    {
        $this->allowed_attributes = $allowed_attributes;
    }

    /**
     * Gets all the current disallowed tags
     *
     * @return array|string[]
     */
    public function getDisallowedTags(): array
    {
        return $this->disallowed_tags;
    }

    /**
     * Sets the current disallowed tags
     *
     * @param array|string[] $disallowed_tags
     */
    public function setDisallowedTags(array $disallowed_tags): void
    {
        $this->disallowed_tags = $disallowed_tags;
    }

    /**
     * Gets all the current disallowed attributes
     *
     * @return array|string[]
     */
    public function getDisallowedAttributes(): array
    {
        return $this->disallowed_attributes;
    }

    /**
     * Sets the current disallowed attributes
     *
     * @param array|string[] $disallowed_attributes
     */
    public function setDisallowedAttributes($disallowed_attributes): void
    {
        $this->disallowed_attributes = $disallowed_attributes;
    }

    /**
     * Determines if the attribute is a special case, e.g. (data-, aria-)
     *
     * @param $attr_name
     * @return bool
     */
    protected function isSpecialCase($attr_name): bool
    {
        return $this->startsWith($attr_name, self::$special_cases);
    }

    /**
     * Determines if the attribute value is an external link
     *
     * SVG presentation attributes (fill, stroke, filter, clip-path, mask,
     * marker-*) carry CSS url() values, and a CSS comment or hex escape placed
     * between `url(` and the scheme defeats a raw regex match while the
     * browser's CSS tokenizer still decodes it into a live external reference.
     * The <style>/style paths already normalize before their checks, so the
     * same normalizer runs here, making every url()-carrying attribute agree.
     * (GHSA-cjfg-j8jp-5xvc)
     *
     * A presentation attribute is parsed with its property's CSS grammar, so
     * `mask="image-set('https://...')"` loads an image with no url() at all.
     * The quoted-string scan the style paths use runs here as well.
     *
     * @param $attr_value
     * @return bool
     */
    protected function isExternalUrl($attr_value): bool
    {
        foreach ($this->cssViews((string) $attr_value) as $css) {
            if (preg_match(self::EXTERNAL_URL, $css) || $this->hasExternalSchemeInImageContext($css)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Determines if an inline `style` attribute carries CSS that would load an
     * external resource or execute.
     *
     * The `<style>` *element* has run its text through hasDangerousStyleContent()
     * since GHSA-93vf-569f-22cq, which normalizes CSS escapes and catches
     * `@import`, `expression()` and `data:`. Inline `style` *attributes* were
     * only ever checked by the EXTERNAL_URL regex, so the identical payload was
     * blocked in a `<style>` block and waved through as an attribute — including
     * escape forms such as `url(\2f\2f evil.example/x)` that no amount of
     * scheme-matching catches. Reuse the element-side check so both paths agree.
     * (GHSA-jfrr-ch68-f2w9)
     *
     * @param string $attr_name
     * @param $attr_value
     * @return bool
     */
    protected function isDangerousStyleAttribute(string $attr_name, $attr_value): bool
    {
        if (strtolower($attr_name) !== 'style') {
            return false;
        }

        return $this->hasDangerousStyleContent((string) $attr_value);
    }

    /**
     * URL-bearing attributes whose values must be scheme-validated.
     *
     * The allow-lists admit many more URL-valued attributes than hyperlinks:
     * `action` (forms), `cite` (quotations), and the media attributes `poster`,
     * `src`, `srcset` and `background`. Restricting the check to href/xlink:href
     * left `form action="javascript:..."` — a complete, submittable form, since
     * `form`, `button`/`input` and `type` are all allowed — intact end-to-end.
     * (GHSA-mrpv-6x26-mf6c)
     *
     * Attributes outside the default allow-list are listed too, because
     * addAllowedAttributes() can admit them: `formaction` submits a form just
     * like `action`, and `data`, `codebase` and `ping` also take URLs.
     */
    const URL_ATTRS = ['href', 'xlink:href', 'action', 'formaction', 'cite', 'poster', 'src', 'srcset', 'background', 'data', 'codebase', 'ping'];

    /**
     * Attributes removed even when an application adds them to the allow-list.
     * `srcdoc` holds a whole HTML document that the browser decodes and runs
     * in the iframe, so neither a scheme check nor attribute escaping makes it
     * safe.
     */
    const ALWAYS_REMOVED_ATTRS = ['srcdoc'];

    /**
     * Determines if a URL-bearing attribute contains a dangerous URL scheme
     * (javascript:, or data: whose declared MIME type is not an inert image).
     * Normalizes control characters before checking to prevent entity-encoding
     * bypasses (CVE-2026-33172 bypass), and judges data: URLs by scheme policy
     * rather than payload content, since Base64 encoding defeats substring
     * matching (GHSA-wcj2-r6vg-rm97). Applies to every URL-bearing attribute in
     * the allow-list, not only hyperlinks (GHSA-mrpv-6x26-mf6c).
     *
     * @param string $attr_name
     * @param string $attr_value
     * @return bool
     */
    protected function isDangerousUrl(string $attr_name, string $attr_value): bool
    {
        if (!in_array(strtolower($attr_name), self::URL_ATTRS, true)) {
            return false;
        }

        // Strip all ASCII control characters and whitespace (0x00-0x20) to prevent
        // bypasses via tab, newline, CR, null bytes, or other control chars
        $normalized = preg_replace('/[\x00-\x20]+/', '', $attr_value);

        // srcset carries several candidates ("a.png 1x, javascript:... 2x"); a
        // scheme hidden in a later candidate must be caught too, so each
        // comma-separated candidate is judged on its own.
        $candidates = strtolower($attr_name) === 'srcset' ? explode(',', $normalized) : [$normalized];

        foreach ($candidates as $candidate) {
            if (preg_match('/^javascript:/i', $candidate)) {
                return true;
            }

            // A data: URL carries an embedded document whose type is declared in the
            // URL itself, and Base64 encoding hides any dangerous marker (`onload`,
            // `<script>`, ...) from a substring test, so `data:` cannot be judged by
            // matching against its content. The old `data:.*onload` heuristic let
            // `data:text/html;base64,...` through. Policy is therefore scheme-level:
            // only inert image types are allowed through, everything script-capable
            // (text/html, image/svg+xml, application/xhtml+xml, ...) is rejected.
            // (GHSA-wcj2-r6vg-rm97)
            if (preg_match('/^data:/i', $candidate)) {
                if (!preg_match('/^data:image\/(?:png|jpe?g|gif|webp|bmp|x-icon|vnd\.microsoft\.icon)[;,]/i', $candidate)) {
                    return true;
                }

                if (preg_match('/^data:.*onload/i', $candidate)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Determines if a <style> element's text content contains CSS that would
     * cause the browser to fetch external resources: @import rules, url()
     * references to external schemes (http, https, ftp, protocol-relative,
     * data:), or legacy IE expression(). CSS hex escapes (\hh ) are decoded
     * first so escape-based bypasses are caught (GHSA-93vf-569f-22cq).
     * Fragment references like url(#gradient) are preserved.
     *
     * @param string $css
     * @return bool
     */
    protected function hasDangerousStyleContent(string $css): bool
    {
        foreach ($this->cssViews($css) as $normalized) {
            if ($this->hasDangerousCssToken($normalized)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Runs the dangerous-token checks against one normalized view of the CSS.
     *
     * @param string $normalized
     * @return bool
     */
    protected function hasDangerousCssToken(string $normalized): bool
    {
        // No trailing \b: normalizeCss() drops tabs, so `@import<tab>url(x)` arrives
        // as `@importurl(x)` and still has to match.
        if (preg_match('/@import/i', $normalized)) {
            return true;
        }
        if (preg_match('/url\s*\(\s*["\']?[\x00-\x20]*' . self::CSS_EXTERNAL_SCHEME . '/i', $normalized)) {
            return true;
        }
        if (preg_match('/expression\s*\(/i', $normalized)) {
            return true;
        }
        // image-set(), cross-fade() and image() load a resource through a quoted
        // string without ever using url(), and the string can sit behind other
        // arguments or nested functions that a single `[^)]*` regex cannot cross
        // (image-set(url(a.png) 1x, "https://evil" 2x)). A custom property can also
        // carry the string and be pulled in later with var(). Walk the CSS once,
        // string-aware and paren-aware, to catch all of these. (GHSA-ww22-4mqv-x5w3)
        if ($this->hasExternalSchemeInImageContext($normalized)) {
            return true;
        }
        return false;
    }

    /**
     * Off-origin schemes for the CSS string scan, anchored at the start of the
     * string value so `background: "not a url https://x"` in `content` is ignored.
     */
    const CSS_STRING_EXTERNAL_SCHEME = '~^[\x00-\x20]*(?:https?:|ftp:|//|data:)~i';

    /**
     * Functions that fetch a resource named by a quoted string argument.
     * `src()` is url() with a string argument (CSS Values 4).
     */
    const CSS_IMAGE_FUNCTIONS = ['image-set', '-webkit-image-set', 'cross-fade', '-webkit-cross-fade', 'image', 'src'];

    /**
     * Single string- and paren-aware pass over normalized CSS. Flags a quoted
     * string beginning with an off-origin scheme when it is an argument (at any
     * nesting depth) to an image function, or the value of a custom property that
     * `var()` could later feed into one. An `@property` rule's `initial-value`
     * is a custom property's value too. Legitimate uses -- a relative image-set
     * candidate, or a URL merely displayed via `content` -- are left alone.
     *
     * @param string $css
     * @return bool
     */
    protected function hasExternalSchemeInImageContext(string $css): bool
    {
        $len = strlen($css);
        $funcStack = [];      // lower-cased function name per open paren
        $prop = '';           // property name of the current declaration
        $readingProp = true;  // true until the declaration's ':'
        $i = 0;

        while ($i < $len) {
            $c = $css[$i];

            // String literal: capture it, then classify.
            if ($c === '"' || $c === "'") {
                $quote = $c;
                $i++;
                $value = '';
                while ($i < $len) {
                    if ($css[$i] === '\\' && $i + 1 < $len) {
                        $value .= $css[$i + 1];
                        $i += 2;
                        continue;
                    }
                    if ($css[$i] === $quote) {
                        $i++; // past the closing quote
                        break;
                    }
                    if ($css[$i] === "\n") {
                        break; // an unescaped newline ends the string for the browser too
                    }
                    $value .= $css[$i];
                    $i++;
                }

                if (preg_match(self::CSS_STRING_EXTERNAL_SCHEME, $value)) {
                    foreach ($funcStack as $fn) {
                        if (in_array($fn, self::CSS_IMAGE_FUNCTIONS, true)) {
                            return true;
                        }
                    }
                    if (strncmp($prop, '--', 2) === 0 || strtolower($prop) === 'initial-value') {
                        return true;
                    }
                }
                continue;
            }

            // Function open: the identifier immediately before '(' is its name.
            if ($c === '(') {
                $j = $i - 1;
                $name = '';
                while ($j >= 0 && preg_match('/[a-z0-9\-]/i', $css[$j])) {
                    $name = $css[$j] . $name;
                    $j--;
                }
                $funcStack[] = strtolower($name);
                $i++;
                continue;
            }
            if ($c === ')') {
                array_pop($funcStack);
                $i++;
                continue;
            }

            // Declaration boundaries (only meaningful outside any function).
            if (empty($funcStack)) {
                if ($c === ':') {
                    $readingProp = false;
                    $i++;
                    continue;
                }
                if ($c === ';' || $c === '{' || $c === '}') {
                    $prop = '';
                    $readingProp = true;
                    $i++;
                    continue;
                }
                if ($readingProp && preg_match('/[a-z0-9\-]/i', $c)) {
                    $prop .= $c;
                }
            }

            $i++;
        }

        return false;
    }

    /**
     * Normalizes CSS into the form a browser's tokenizer sees, so the
     * dangerous-token checks cannot be split apart by syntax the browser
     * discards.
     *
     * Order matters:
     *  1. Line endings are preprocessed as the browser does (`\r\n`, `\r` and
     *     `\f` become `\n`), so every later step only has one newline to handle.
     *  2. Comments are removed. As far as the checks are concerned a comment
     *     can sit *inside* a token, so leaving them in means every token check
     *     can be cut in half.
     *  3. CSS escapes are decoded in a single left-to-right pass, so `\68 ttps:`
     *     is seen as the scheme it is and an escaped backslash can never pair
     *     up with the character after it. A backslash followed by a newline is a
     *     line continuation that the browser removes (GHSA-94fv-h7hv-365q).
     *     A decoded character is never CSS syntax to the browser, so the ones
     *     the checks treat as syntax are made inert; see decodedCssChar().
     *  4. Raw tabs are removed, because the URL parser removes them, so
     *     `"ht<tab>tps://"` is the same URL as `"https://"`.
     *
     * Decoding can spell out `/*` (`\2f\2a`), which is never a comment to a
     * browser but could look like one to a later comment strip. Callers check
     * both this text and a comment-stripped copy of it; see cssViews().
     *
     * Other whitespace is left alone. It is inert to browsers, and collapsing
     * it would risk false positives on legitimate multi-line CSS.
     *
     * @param string $css
     * @return string
     */
    protected function normalizeCss(string $css): string
    {
        $css = str_replace(["\r\n", "\r", "\f"], "\n", $css);
        $css = $this->stripCssComments($css);

        $css = preg_replace_callback(
            '/\\\\(?:(\n)|([0-9a-fA-F]{1,6})[ \t\n]?|(.))/s',
            function ($m) {
                if (($m[1] ?? '') !== '') {
                    return '';
                }
                if (($m[2] ?? '') !== '') {
                    $code = hexdec($m[2]);
                    $char = ($code > 0 && $code <= 0x10FFFF) ? mb_chr($code, 'UTF-8') : false;
                    return $this->decodedCssChar($char === false ? "\u{FFFD}" : $char);
                }
                return $this->decodedCssChar($m[3]);
            },
            $css
        ) ?? $css;

        return str_replace("\t", '', $css);
    }

    /**
     * Maps a character produced by a CSS escape to what the checks should see.
     *
     * To the browser an escaped character is always part of an identifier,
     * string or URL, never syntax. The checks walk quotes, parens and
     * declaration punctuation, so a decoded `"` or `;` left as is would end a
     * string or a declaration the browser never ended, and hide what follows.
     * Those become an inert `_`. A decoded backslash becomes `/`, because the
     * URL parser reads `\` as `/` (`"\\\\evil.example"` is `//evil.example`).
     * Decoded tab and newlines are dropped, as the URL parser drops them, and
     * other control characters become a space, as leading ones are trimmed.
     *
     * @param string $char
     * @return string
     */
    protected function decodedCssChar(string $char): string
    {
        if ($char === '\\') {
            return '/';
        }
        if (strpos("\"'(){};", $char) !== false) {
            return '_';
        }
        if ($char === "\t" || $char === "\n" || $char === "\r") {
            return '';
        }
        if (strlen($char) === 1 && (ord($char) < 0x20 || ord($char) === 0x7F)) {
            return ' ';
        }
        return $char;
    }

    /**
     * The views of a CSS value the dangerous-token checks run against: the
     * normalized text, and the same text with any comment that decoding spelled
     * out removed. The first is what the browser sees; the second keeps a
     * decoded `/*` from splitting a token the checks look for.
     *
     * @param string $css
     * @return string[]
     */
    protected function cssViews(string $css): array
    {
        $normalized = $this->normalizeCss($css);
        return [$normalized, $this->stripCssComments($normalized)];
    }

    /**
     * Removes CSS comments, string-aware.
     *
     * A plain regex treats a `/*` sequence that appears inside a string literal
     * as the start of a comment, so an unterminated one -- `content:"/*"` -- would
     * swallow everything after it, hiding whatever dangerous tokens followed. To a
     * browser that `/*` is just string content, not a comment. Walk the CSS and
     * only strip `/* ... *``/` when outside a `"..."` or `'...'` string. An
     * unterminated real comment still runs to end-of-input.
     *
     * @param string $css
     * @return string
     */
    protected function stripCssComments(string $css): string
    {
        $len = strlen($css);
        $out = '';
        $quote = null;
        $i = 0;

        while ($i < $len) {
            $c = $css[$i];

            if ($quote !== null) {
                $out .= $c;
                if ($c === '\\' && $i + 1 < $len) {
                    $out .= $css[$i + 1];
                    $i += 2;
                    continue;
                }
                if ($c === $quote || $c === "\n") {
                    $quote = null;
                }
                $i++;
                continue;
            }

            if ($c === '"' || $c === "'") {
                $quote = $c;
                $out .= $c;
                $i++;
                continue;
            }

            if ($c === '/' && $i + 1 < $len && $css[$i + 1] === '*') {
                $i += 2;
                while ($i < $len && !($css[$i] === '*' && $i + 1 < $len && $css[$i + 1] === '/')) {
                    $i++;
                }
                $i += 2; // past the closing */ (harmless past EOF)
                continue;
            }

            $out .= $c;
            $i++;
        }

        return $out;
    }

    /**
     * Post-serialization cleanup hook. It no longer changes the output.
     *
     * It used to run JAVASCRIPT_ATTR, SNEAKY_ONLOAD, SNEAKY_DATA_URL and an HTML
     * comment strip over the serialized string, where a regex can't tell an
     * attribute value from text. isDangerousUrl() applies the same scheme policy
     * to the DOM before serialization, and comments are removed there too
     * (sanitizeDocumentNodes(), stripAttributeComments()). Kept so subclasses
     * that override or call it keep working.
     *
     * @param string $output
     * @return string
     */
    protected function regexCleaning(string $output): string
    {
        return $output;
    }

    /**
     * Loads appropriate DOMDocument object
     *
     * Hardens the loader against XML External Entity (XXE) and
     * billion-laughs attacks by:
     *   - stripping `<!DOCTYPE …>` and any `<!ENTITY …>` declarations from
     *     the input *before* parsing (sanitized SVG/HTML never legitimately
     *     needs a doctype or entity declarations);
     *   - passing `LIBXML_NONET` so the parser cannot make outbound HTTP /
     *     filesystem requests for external entities or DTDs;
     *   - on PHP < 8 (where the default did load external entities),
     *     calling `libxml_disable_entity_loader(true)` for the duration of
     *     the parse. The function is deprecated but still a no-op on PHP 8+.
     *
     * @param string $content
     * @return \DOMDocument
     */
    protected function loadDocument(string $content): \DOMDocument
    {
        $content = self::stripDoctypeAndEntities($content);

        $document = new \DOMDocument();

        $internalErrors = libxml_use_internal_errors(true);
        libxml_clear_errors();

        $previousEntityLoader = null;
        if (\PHP_VERSION_ID < 80000 && function_exists('libxml_disable_entity_loader')) {
            $previousEntityLoader = libxml_disable_entity_loader(true);
        }

        $libxmlOptions = LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING;

        try {
            switch ($this->document_type) {
                case self::SVG:
                case self::MATHML:
                    @$document->loadXML($content, $libxmlOptions);
                    break;
                default:
                    @$document->loadHTML($content, $libxmlOptions);
            }
        } finally {
            if ($previousEntityLoader !== null) {
                libxml_disable_entity_loader($previousEntityLoader);
            }
            libxml_use_internal_errors($internalErrors);
        }

        return $document;
    }

    /**
     * Strip DOCTYPE and ENTITY declarations from a sanitizer input.
     *
     * Sanitized content (SVG/HTML/MathML uploaded by users) has no legitimate
     * use for either, so we excise them before parsing — even with
     * `LIBXML_NONET` and the entity loader disabled, eliminating the
     * declarations entirely is the cleanest defense against future libxml
     * regressions.
     */
    private static function stripDoctypeAndEntities(string $content): string
    {
        // Quoted strings are skipped whole, so a `>` or `]` inside an identifier
        // or entity value can't end the match early, and the internal subset
        // `[...]` is consumed before the closing `>`.
        $content = preg_replace(
            '/<!DOCTYPE\b(?:[^>\["\']++|"[^"]*+"|\'[^\']*+\')*+(?:\[(?:[^\]"\']++|"[^"]*+"|\'[^\']*+\')*+\])?[^>]*+>/is',
            '',
            $content
        ) ?? $content;
        $content = preg_replace('/<!ENTITY\b[^>]*>/i', '', $content) ?? $content;
        return $content;
    }

    /**
     * Serializes the document.
     *
     * With `remove-html-tags`, the doctype and the html and body elements are
     * left out and their children written in their place. With
     * `remove-xml-tags`, the XML declaration is left out. Both happen on the
     * DOM, never on the serialized string, since libxml writes `<` unescaped in
     * some attribute values.
     *
     * @param \DOMDocument $document
     * @param array $options
     * @return false|string
     */
    protected function saveDocument(\DOMDocument $document, array $options = [])
    {
        $xml = $this->document_type === self::SVG || $this->document_type === self::MATHML;
        $unwrap = !empty($options['remove-html-tags']);
        $dropDeclaration = $xml && !empty($options['remove-xml-tags']);

        if (!$unwrap && !$dropDeclaration) {
            return $xml ? $document->saveXML($document) : $document->saveHTML($document);
        }

        $content = '';
        if ($xml && !$dropDeclaration && preg_match('/^<\?xml[^>]*\?>\n?/', (string) $document->saveXML($document), $m)) {
            // The declaration libxml writes first; its content is libxml's own.
            $content = $m[0];
        }

        if ($unwrap) {
            $this->unwrapNestedRootTags($document);
        }

        $trim = false;
        return $content . $this->serializeChildren($document, $unwrap, $trim);
    }

    /**
     * Serializes a node's children, writing the children of an html or body
     * element in its place when $unwrap is set. Whitespace right after a tag
     * that is left out is dropped, as the old output regex did.
     *
     * @param \DOMNode $parent
     * @param bool $unwrap
     * @param bool $trim
     * @return string
     */
    private function serializeChildren(\DOMNode $parent, bool $unwrap, bool &$trim): string
    {
        $document = $parent instanceof \DOMDocument ? $parent : $parent->ownerDocument;
        $xml = $this->document_type === self::SVG || $this->document_type === self::MATHML;
        $content = '';

        foreach ($parent->childNodes as $child) {
            if ($unwrap && $child->nodeType === XML_DOCUMENT_TYPE_NODE) {
                $trim = true;
                continue;
            }
            if ($unwrap && $this->isRootTag($child)) {
                $trim = true;
                $content .= $this->serializeChildren($child, $unwrap, $trim);
                $trim = true;
                continue;
            }
            $chunk = $xml ? $document->saveXML($child) : $document->saveHTML($child);
            if ($trim) {
                $chunk = ltrim($chunk);
                $trim = $chunk === '';
            }
            $content .= $chunk;
        }

        return $content;
    }

    /**
     * Replaces every html and body element inside another element with its
     * children. Those on the path from the document down are left for
     * serializeChildren(), since a document can't hold more than one element.
     *
     * @param \DOMDocument $document
     */
    protected function unwrapNestedRootTags(\DOMDocument $document): void
    {
        $elements = [];
        foreach ($document->getElementsByTagName('*') as $element) {
            if (!$this->isRootTag($element)) {
                continue;
            }
            for ($node = $element->parentNode; $this->isRootTag($node); $node = $node->parentNode) {
            }
            if ($node instanceof \DOMElement) {
                $elements[] = $element;
            }
        }

        foreach ($elements as $element) {
            $parent = $element->parentNode;
            while ($element->firstChild) {
                $parent->insertBefore($element->firstChild, $element);
            }
            $parent->removeChild($element);
        }
    }

    /**
     * @param \DOMNode $node
     * @return bool
     */
    private function isRootTag(\DOMNode $node): bool
    {
        return $node instanceof \DOMElement && in_array(strtolower($node->localName), self::$root, true);
    }

    /**
     * Helper method to provide str_starts_with functionality that can take an array of needles
     *
     * @param string $haystack
     * @param $needle
     * @param bool $case_sensitive
     * @return bool
     */
    protected function startsWith(string $haystack, $needle, bool $case_sensitive = true): bool
    {
        $status = false;
        $compare_func = $case_sensitive ? 'mb_strpos' : 'mb_stripos';
        foreach ((array)$needle as $each_needle) {
            $status = $each_needle === '' || $compare_func($haystack, $each_needle) === 0;
            if ($status) {
                break;
            }
        }
        return $status;
    }

}

