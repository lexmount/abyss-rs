//! Serde also accepts a positional array for a named struct. Inspection
//! fields are JSON objects. Require a map without buffering a second JSON tree.

use std::{fmt, marker::PhantomData};

use serde::{
    Deserialize, Deserializer,
    de::{
        DeserializeSeed, MapAccess, Visitor,
        value::{MapAccessDeserializer, StringDeserializer},
    },
};

// The body and process entry are tagged objects whose fields, including
// the discriminants, are exclusively strings. Pass each string through by
// ownership so Serde cannot accept object or numeric variant identifiers.
struct StringValues<A>(A);

impl<'de, A: MapAccess<'de>> MapAccess<'de> for StringValues<A> {
    type Error = A::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, A::Error> {
        self.0.next_key_seed(seed)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, A::Error> {
        seed.deserialize(StringDeserializer::new(self.0.next_value::<String>()?))
    }
}

struct Object<T, const STRINGS: bool = false>(T);

impl<'de, T: Deserialize<'de>, const STRINGS: bool> Deserialize<'de> for Object<T, STRINGS> {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T, const STRINGS: bool>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>, const STRINGS: bool> Visitor<'de> for ObjectVisitor<T, STRINGS> {
            type Value = Object<T, STRINGS>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                if STRINGS {
                    T::deserialize(MapAccessDeserializer::new(StringValues(map))).map(Object)
                } else {
                    T::deserialize(MapAccessDeserializer::new(map)).map(Object)
                }
            }
        }

        input.deserialize_map(ObjectVisitor(PhantomData))
    }
}

pub fn required<'de, D: Deserializer<'de>, T: Deserialize<'de>>(input: D) -> Result<T, D::Error> {
    Object::<T>::deserialize(input).map(|object| object.0)
}

pub fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> Result<Option<T>, D::Error> {
    Ok(Option::<Object<T>>::deserialize(input)?.map(|object| object.0))
}

pub fn list<'de, D: Deserializer<'de>, T: Deserialize<'de>>(input: D) -> Result<Vec<T>, D::Error> {
    Ok(Vec::<Object<T>>::deserialize(input)?
        .into_iter()
        .map(|object| object.0)
        .collect())
}

pub fn strings<'de, D: Deserializer<'de>, T: Deserialize<'de>>(input: D) -> Result<T, D::Error> {
    Object::<T, true>::deserialize(input).map(|object| object.0)
}

pub fn nullable_strings<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> Result<Option<T>, D::Error> {
    Ok(Option::<Object<T, true>>::deserialize(input)?.map(|object| object.0))
}
