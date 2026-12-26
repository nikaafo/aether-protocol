//! Payment-provider routing: the RU domain uses ЮKassa, the international one a MoR.
//!
//! Rule from `docs/legal/ENTITIES.md` §3–§5:
//!
//! ```text
//! country ∈ {RU, KZ, BY, AM, KG, UZ}  → ЮKassa, RU seller, RUB
//! country ∉ that list                 → MoR if configured, else Stripe, else 503
//! ```
//!
//! A RU-region buyer must **never** see a MoR checkout, and an international buyer
//! must never see ЮKassa. If the chosen provider is not configured the answer is
//! [`Provider::None`] (the caller returns 503) — never a silent fallback to the wrong
//! provider, because that would charge the wrong entity in the wrong currency.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Yookassa,
    Mor,
    Stripe,
    /// Nothing configured for this buyer: the caller must refuse (503).
    None,
}

/// Countries served by the RU entity through ЮKassa, in RUB.
pub const RU_REGION: &[&str] = &["RU", "KZ", "BY", "AM", "KG", "UZ"];

/// Which payment providers this deployment has credentials for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Providers {
    pub yookassa: bool,
    pub mor: bool,
    pub stripe: bool,
}

/// Pick the provider from the buyer's country. The country is matched
/// case-insensitively; the answer is a single provider or [`Provider::None`].
pub fn provider_for_country(country: &str, providers: &Providers) -> Provider {
    let region = RU_REGION.contains(&country.trim().to_ascii_uppercase().as_str());
    if region {
        if providers.yookassa {
            Provider::Yookassa
        } else {
            Provider::None
        }
    } else if providers.mor {
        Provider::Mor
    } else if providers.stripe {
        Provider::Stripe
    } else {
        Provider::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Providers {
        Providers {
            yookassa: true,
            mor: true,
            stripe: true,
        }
    }

    #[test]
    fn the_ru_region_uses_yookassa_never_a_mor() {
        for country in RU_REGION {
            assert_eq!(provider_for_country(country, &all()), Provider::Yookassa);
            // Even with only a MoR configured, a RU buyer is refused, not sent to a MoR.
            let mor_only = Providers {
                yookassa: false,
                mor: true,
                stripe: false,
            };
            assert_eq!(provider_for_country(country, &mor_only), Provider::None);
        }
    }

    #[test]
    fn international_uses_the_mor_then_stripe() {
        let mor = Providers {
            yookassa: true,
            mor: true,
            stripe: false,
        };
        assert_eq!(provider_for_country("DE", &mor), Provider::Mor);
        let stripe = Providers {
            yookassa: true,
            mor: false,
            stripe: true,
        };
        assert_eq!(provider_for_country("DE", &stripe), Provider::Stripe);
        assert_eq!(provider_for_country("US", &Providers::default()), Provider::None);
    }

    #[test]
    fn a_non_ru_buyer_never_sees_yookassa() {
        // YooKassa configured, MoR and Stripe not: an international buyer is refused.
        let yookassa_only = Providers {
            yookassa: true,
            mor: false,
            stripe: false,
        };
        assert_eq!(provider_for_country("DE", &yookassa_only), Provider::None);
    }

    #[test]
    fn country_is_case_insensitive_and_trimmed() {
        assert_eq!(provider_for_country(" ru ", &all()), Provider::Yookassa);
        assert_eq!(provider_for_country("de", &all()), Provider::Mor);
    }
}
