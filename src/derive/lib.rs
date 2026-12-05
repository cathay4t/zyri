// SPDX-License-Identifier: Apache-2.0

//! Derive macros for secret-safe Zyri formatting.
//!
//! [`JsonDisplay`] implements `Display` using JSON.
//!
//! [`JsonDisplayHideSecrets`] implements `Display` using JSON after invoking
//! `hide_secrets()` on a clone.
//!
//! [`DebugHideSecrets`] implements `Debug` using JSON after invoking
//! `hide_secrets()` on a clone.

use proc_macro::TokenStream;
use quote::quote;
use syn::{DeriveInput, parse_macro_input};

#[proc_macro_derive(JsonDisplay)]
pub fn derive_json_display(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    let class_name = &input.ident;

    TokenStream::from(quote! {
        impl std::fmt::Display for #class_name {
            fn fmt(
                &self,
                formatter: &mut std::fmt::Formatter<'_>,
            ) -> std::fmt::Result {
                match serde_json::to_string(&self) {
                    Ok(value) => write!(formatter, "{value}"),
                    Err(_) => write!(formatter, "{self:?}"),
                }
            }
        }
    })
}

#[proc_macro_derive(JsonDisplayHideSecrets)]
pub fn derive_json_display_hide_secrets(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    let class_name = &input.ident;

    TokenStream::from(quote! {
        impl std::fmt::Display for #class_name {
            fn fmt(
                &self,
                formatter: &mut std::fmt::Formatter<'_>,
            ) -> std::fmt::Result {
                let mut value = self.clone();
                value.hide_secrets();
                match serde_json::to_string(&value) {
                    Ok(value) => write!(formatter, "{value}"),
                    Err(_) => write!(formatter, "<display error>"),
                }
            }
        }
    })
}

#[proc_macro_derive(DebugHideSecrets)]
pub fn derive_debug_hide_secrets(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    let class_name = &input.ident;

    TokenStream::from(quote! {
        impl std::fmt::Debug for #class_name {
            fn fmt(
                &self,
                formatter: &mut std::fmt::Formatter<'_>,
            ) -> std::fmt::Result {
                let mut value = self.clone();
                value.hide_secrets();
                match serde_json::to_string(&value) {
                    Ok(value) => write!(formatter, "{value}"),
                    Err(_) => write!(formatter, "<debug error>"),
                }
            }
        }
    })
}
