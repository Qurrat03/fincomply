"""Illustrative financial exposure model (scenario-based, NOT a prediction of actual loss)."""
def affected_transactions(daily_tx, downtime_hours):
    return daily_tx * (downtime_hours / 24.0)          # Eq. (1)

def exposure(daily_tx=10000, downtime_hours=2.0, loss_per_tx=500.0):
    n = affected_transactions(daily_tx, downtime_hours)
    return {"daily_transactions": daily_tx, "downtime_hours": downtime_hours, "assumed_loss_per_transaction": loss_per_tx,
            "affected_transactions": round(n, 2), "illustrative_exposure": round(n * loss_per_tx, 2),          # Eq. (2)
            "labels": {"actual_financial_loss": "Not measured", "affected_transactions": "Calculated",
                       "loss_per_transaction": "User-defined assumption", "total_exposure": "Illustrative scenario only"}}
