//! The wire schema uses strings for unit variants. Serde's default enum
//! decoder also accepts an object such as {"user": null} for the same role.

use std::borrow::Cow;

use serde::{Deserialize, Deserializer, de::value::StrDeserializer};

#[derive(Deserialize)]
#[serde(transparent)]
struct Label<'a>(#[serde(borrow)] Cow<'a, str>);

pub fn required<'de, D: Deserializer<'de>, T: Deserialize<'de>>(input: D) -> Result<T, D::Error> {
    let label = Label::deserialize(input)?;
    T::deserialize(StrDeserializer::new(&label.0))
}

pub fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> Result<Option<T>, D::Error> {
    Option::<Label<'_>>::deserialize(input)?
        .map(|label| T::deserialize(StrDeserializer::new(&label.0)))
        .transpose()
}
