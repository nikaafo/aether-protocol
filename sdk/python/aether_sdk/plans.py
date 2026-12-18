class PlanCode:
    FREE = "free"
    PRO = "pro"
    BUSINESS = "business"
    ENTERPRISE = "enterprise"

class Plan:
    def __init__(self, code, name, included_tokens_per_month, price_monthly_cents, features=None, limits=None):
        self.code = code
        self.name = name
        self.included_tokens_per_month = included_tokens_per_month
        self.price_monthly_cents = price_monthly_cents
        self.features = features or {}
        self.limits = limits or {}
    def has_feature(self, feature):
        return bool(self.features.get(feature, False))
    def limit(self, name):
        return int(self.limits.get(name, 0))

class QuotaUsage:
    def __init__(self, used_tokens, included_tokens):
        self.used_tokens = used_tokens
        self.included_tokens = included_tokens
    @property
    def remaining(self):
        return max(self.included_tokens - self.used_tokens, 0)
    @property
    def over_quota(self):
        return self.used_tokens > self.included_tokens

class PlanManager:
    def __init__(self, plan):
        self.plan = plan
        self.used_tokens = 0
    def has_feature(self, feature):
        return self.plan.has_feature(feature)
    def limit(self, name):
        return self.plan.limit(name)
    def record_tokens(self, tokens):
        self.used_tokens += tokens
    @property
    def usage(self):
        return QuotaUsage(self.used_tokens, self.plan.included_tokens_per_month)
    def upgrade(self, plan):
        self.plan = plan