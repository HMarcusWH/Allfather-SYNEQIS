import FFBBP.Foundations.BinaryDecisionBounds

open FFBBP.FiniteLaw FFBBP.FiniteSupport FFBBP.FiniteVariation
open FFBBP.FiniteDecisionLaws FFBBP.BinaryDecisionBounds FFBBP.ChannelVariation

namespace SyneqisObservationTest

def quarters : Nat → Law Bool
  | 0 => ⟨[(true, 0), (false, 4)], by decide⟩
  | 1 => ⟨[(true, 1), (false, 3)], by decide⟩
  | 2 => ⟨[(true, 2), (false, 2)], by decide⟩
  | 3 => ⟨[(true, 3), (false, 1)], by decide⟩
  | _ => ⟨[(true, 4), (false, 0)], by decide⟩

def labels : LabelSpace Bool := binaryLabels true false (by decide)

def rule (yes no : Nat) : FiniteRule Bool Bool labels where
  row x := quarters (if x then yes else no)
  rowCovers := by
    intro x y _
    cases y with
    | true => exact Or.inl rfl
    | false => exact Or.inr (Or.inl rfl)

example (p q : Law Bool) (r : FiniteRule Bool Bool labels) :
    RatioLE (totalVariation (ruleOutput p r) (ruleOutput q r)) (totalVariation p q) :=
  channelVariationBound p q r.row

example (p q : Law Bool) (r : FiniteRule Bool Bool labels) :
    RatioLE oneRatio (ratioAdd
      (ratioAdd (labelError (ruleOutput p r) true) (labelError (ruleOutput q r) false))
      (totalVariation p q)) :=
  binaryRuleErrorBound p q true false (by decide) r

#print axioms FFBBP.BinaryDecisionBounds.binaryRuleErrorBound
#print axioms FFBBP.ChannelVariation.channelVariationBound

#eval do
  for i in [0:5] do
    for j in [0:5] do
      for k in [0:5] do
        for l in [0:5] do
          let p := quarters i
          let q := quarters j
          let r := rule k l
          let left := ruleOutput p r
          let right := ruleOutput q r
          let values := [totalVariation p q, totalVariation left right, labelError left true, labelError right false]
          let ratios := values.map fun (v : Ratio) => s!"{v.num}/{v.den}"
          IO.println ("observation " ++ String.intercalate " " ([toString i,toString j,toString k,toString l] ++ ratios))

end SyneqisObservationTest
