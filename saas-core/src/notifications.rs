use crate::plans::Plan;

#[derive(Clone, Debug)]
pub struct EmailMessage {
    pub to: String,
    pub subject: String,
    pub body: String,
}

fn price(cents: u32) -> String {
    format!("${}.{:02}", cents / 100, cents % 100)
}

pub fn trial_ending(to: &str, plan: &Plan, days_left: u32) -> EmailMessage {
    EmailMessage {
        to: to.into(),
        subject: format!("Your {} trial ends in {days_left} days", plan.name),
        body: format!(
            "Your {name} trial ends in {days_left} days.\n\nPlan: {name} ({price}/month)\n\nAdd a payment method in Billing to keep the plan.\n",
            name = plan.name,
            price = price(plan.price_monthly_cents),
        ),
    }
}

pub fn trial_ended(to: &str, plan: &Plan) -> EmailMessage {
    EmailMessage {
        to: to.into(),
        subject: format!("Your {} trial has ended", plan.name),
        body: format!(
            "Your {name} trial has ended. The workspace is on the Free plan until you choose a paid plan.\n",
            name = plan.name,
        ),
    }
}

pub fn payment_failed(to: &str, plan: &Plan) -> EmailMessage {
    EmailMessage {
        to: to.into(),
        subject: format!("Payment failed for {}", plan.name),
        body: format!(
            "We could not charge the payment method for {name}. Update it in Billing to avoid losing access.\n",
            name = plan.name,
        ),
    }
}

pub fn invoice_created(
    to: &str,
    amount_cents: i64,
    period_start: &str,
    period_end: &str,
) -> EmailMessage {
    EmailMessage {
        to: to.into(),
        subject: "Your invoice is ready".into(),
        body: format!(
            "Invoice for {period_start}..{period_end}: ${}.{:02}.\n\nDownload it from Billing.\n",
            amount_cents / 100,
            amount_cents % 100,
        ),
    }
}
