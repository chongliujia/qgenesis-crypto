//! Chapter 039's public, synthetic ledger. Shared by the host replay and
//! the test-only signed delivery path. The caller checks routing and authority.

pub(super) type Body = [u8; 114];

pub(super) fn fields(body: &Body) -> Result<(u64, u64), core::array::TryFromSliceError> {
    let amount = u64::from_le_bytes(body[98..106].try_into()?);
    let sequence = u64::from_le_bytes(body[106..].try_into()?);
    Ok((amount, sequence))
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Reject {
    Sequence,
    Zero,
    Funds,
    CreditOverflow,
    SequenceOverflow,
}

pub(super) fn apply(state: &mut [u64; 3], (amount, sequence): (u64, u64)) -> Result<(), Reject> {
    let [sender, recipient, next] = *state;
    if sequence != next {
        return Err(Reject::Sequence);
    }
    if amount == 0 {
        return Err(Reject::Zero);
    }
    // No writes until all three candidate values are representable.
    let debit = sender.checked_sub(amount).ok_or(Reject::Funds)?;
    let credit = recipient
        .checked_add(amount)
        .ok_or(Reject::CreditOverflow)?;
    let following = next.checked_add(1).ok_or(Reject::SequenceOverflow)?;
    *state = [debit, credit, following];
    Ok(())
}
