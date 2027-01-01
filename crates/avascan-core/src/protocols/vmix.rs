//! vMix tells over its web interface which outputs it has and how it sends
//! them. SRT outputs announce themselves nowhere else.

use crate::util::{unescape, xml_text};

/// The port of the web interface.
pub const PORT: u16 = 8088;

/// What a vMix says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vmix {
    /// Such as `vMix Pro 30.0.0.44`.
    pub product: String,
    /// The identities of its inputs, which a copy of its preset shares.
    pub inputs: Vec<String>,
    pub outputs: Vec<Output>,
}

/// An output and how it is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub number: u32,
    /// What it shows, such as `Mix 2`.
    pub source: String,
    pub srt: bool,
    pub ndi: bool,
    pub omt: bool,
}

/// Reads the answer of `/api`, unless it was cut off.
pub fn parse(xml: &str) -> Option<Vmix> {
    let (xml, _) = xml.split_once("<vmix>")?.1.split_once("</vmix>")?;
    let version = xml_text(xml, "version")?;
    let edition = xml_text(xml, "edition").unwrap_or_default();
    let inputs = xml.split("<input ").skip(1);
    let inputs = inputs.filter_map(|rest| attribute(rest.split('>').next()?, "key"));
    let outputs = xml.split("<output ").skip(1).filter_map(|rest| {
        let tag = rest.split('>').next()?;
        let value = |name| attribute(tag, name);
        let is_on = |name| value(name).is_some_and(|v| v.eq_ignore_ascii_case("true"));
        // The others are screens.
        if value("type")? != "output" {
            return None;
        }
        let source = [
            value("source"),
            value("mix").or_else(|| value("inputNumber")),
        ];
        Some(Output {
            number: value("number")?.parse().ok()?,
            source: source.into_iter().flatten().collect::<Vec<_>>().join(" "),
            srt: is_on("srt"),
            ndi: is_on("ndi"),
            omt: is_on("omt"),
        })
    });
    Some(Vmix {
        product: format!("vMix {edition} {version}").replace("  ", " "),
        inputs: inputs.collect(),
        outputs: outputs.collect(),
    })
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    let (_, value) = tag.split_once(&format!("{name}=\""))?;
    Some(unescape(value.split('"').next()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_outputs() {
        let xml = r#"<vmix><version>30.0.0.44</version><edition>Pro</edition><inputs>
            <input key="a" number="1" type="Colour">Colour</input></inputs><outputs>
            <output type="fullscreen" number="1" source="Output" />
            <output type="output" number="1" source="Mix" mix="1" srt="True" omt="True" />
            <output type="output" number="2" source="Output" ndi="True" />
            </outputs></vmix>"#;
        let vmix = parse(xml).unwrap();
        assert_eq!(vmix.product, "vMix Pro 30.0.0.44");
        assert_eq!(vmix.inputs, ["a"]);
        let of = |number, source: &str, srt, ndi, omt| Output {
            number,
            source: source.into(),
            srt,
            ndi,
            omt,
        };
        assert_eq!(
            vmix.outputs,
            [
                of(1, "Mix 1", true, false, true),
                of(2, "Output", false, true, false)
            ]
        );
        assert_eq!(parse("<html>404</html>"), None);
        assert_eq!(parse("<vmix><output "), None);
        assert_eq!(parse(xml.split_once("<outputs>").unwrap().0), None);
    }
}
