//! Shared self-serve SaaS primitives for Aether and DeductionDesk.
//!
//! The crate owns the commercial catalogue, entitlement calculation, quota
//! arithmetic and Stripe webhook signature/event parsing. Product crates keep
//! their own API casing and storage; this crate is the single source of truth
//! for what a plan includes.

pub mod billing;
pub mod invoice;
pub mod mor;
pub mod notifications;
pub mod plans;
pub mod routing;
pub mod stripe;
pub mod subscription;

pub use billing::StripeConfig;
pub use invoice::BillingInvoice;
pub use plans::{
    catalog, catalog_for, entitlements, find, plan_for, quota, BillingModel, Entitlements, Limits,
    Plan, Product, Quota,
};
pub use stripe::{
    parse_event, subscription_change, verify_signature, StripeEvent, SubscriptionChange,
};
pub use subscription::{Subscription, SubscriptionStatus};
