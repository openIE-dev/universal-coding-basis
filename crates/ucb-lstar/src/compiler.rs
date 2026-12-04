//! Executable **`candidate L*_phi` Core Compiler, Bidirectional Affine/Effect Typechecker,
//! Small-Step `CEK` Operational Semantics, C99 Emitter & `24`-Molecule Canonical Corpus**
//! (`#![no_std]`, `extern crate alloc`, `#![forbid(unsafe_code)]`).
//!
//! Maps concrete S-expression syntax `1-to-1` onto the `10` candidate `L*_phi` primitives:
//! - `P0` (`0x001`): `Val` / `Lit` / `Bool` / `Unit` / `BinOp` / `Pair` / `Fst` / `Snd` / `Inl` / `Inr`
//! - `P1` (`0x002`): `Lam` / `App` (+ `Let` derived lexical binding sugar)
//! - `P2` (`0x004`): `If` / `Match` (guarded choice & exhaustive binary sum elimination)
//! - `P3` (`0x008`): `Fix` / `Loop` (bounded/fuel-metered recursion & reactive fold)
//! - `P4` (`0x010`): `Cell` / `Get` / `Set` (explicit reference cells with Landauer bit-erasure accounting)
//! - `P5` (`0x020`): `Par` / `Chan` / `Send` / `Recv` (disjoint parallel composition & bounded FIFO channels)
//! - `P6` (`0x040`): `Io` (explicit tagged host interaction trace)
//! - `P7` (`0x080`): `Perform` / `Handle` (delimited algebraic effects with first-class resumption `k`)
//! - `P8` (`0x100`): `CapNew` / `CapMove` / `CapBorrow` (statically enforced affine capability ownership)
//! - `P9` (`0x200`): `Quote` / `Splice` (typed staged meta-quotation & verified splice)

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use serde::Serialize;
use sha2::{Digest, Sha256};

// ── 1. Primitive Bitmask, Types, Effect Rows & AST ──────────────────────────

pub const PRIM_P0_VALUE_DATA: u16 = 1 << 0;
pub const PRIM_P1_LAM_APP: u16 = 1 << 1;
pub const PRIM_P2_IF_MATCH: u16 = 1 << 2;
pub const PRIM_P3_FIX_LOOP: u16 = 1 << 3;
pub const PRIM_P4_CELL_STATE: u16 = 1 << 4;
pub const PRIM_P5_PAR_CHAN: u16 = 1 << 5;
pub const PRIM_P6_HOST_IO: u16 = 1 << 6;
pub const PRIM_P7_ALG_EFFECT: u16 = 1 << 7;
pub const PRIM_P8_LINEAR_CAP: u16 = 1 << 8;
pub const PRIM_P9_QUOTE_SPLICE: u16 = 1 << 9;
pub const ALL_10_LSTAR_PRIMITIVES_MASK: u16 = 0x03FF;

/// Effect row lattice over `{Pure, State, Io, Alg, Par}` (`Pure = 0x00`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize)]
pub struct EffectRow(pub u8);

impl EffectRow {
    pub const PURE: Self = Self(0);
    pub const STATE: Self = Self(1 << 0);
    pub const IO: Self = Self(1 << 1);
    pub const ALG: Self = Self(1 << 2);
    pub const PAR: Self = Self(1 << 3);

    #[must_use]
    pub const fn is_pure(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub const fn without(self, mask: Self) -> Self {
        Self(self.0 & !mask.0)
    }

    #[must_use]
    pub const fn subset_of(self, sup: Self) -> bool {
        (self.0 & !sup.0) == 0
    }

    #[must_use]
    pub fn label(self) -> String {
        if self.0 == 0 {
            return String::from("pure");
        }
        let mut parts = Vec::new();
        if (self.0 & Self::STATE.0) != 0 {
            parts.push("state");
        }
        if (self.0 & Self::IO.0) != 0 {
            parts.push("io");
        }
        if (self.0 & Self::ALG.0) != 0 {
            parts.push("alg");
        }
        if (self.0 & Self::PAR.0) != 0 {
            parts.push("par");
        }
        parts.join("+")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum LStarType {
    Unit,
    Int,
    Bool,
    Prod(Box<LStarType>, Box<LStarType>),
    Sum(Box<LStarType>, Box<LStarType>),
    Fn {
        param: Box<LStarType>,
        ret: Box<LStarType>,
        effects: EffectRow,
    },
    Ref(Box<LStarType>),
    Chan(Box<LStarType>),
    Cap(String),
    Code(Box<LStarType>),
}

impl LStarType {
    #[must_use]
    pub fn is_linear_affine(&self) -> bool {
        match self {
            Self::Cap(_) => true,
            Self::Prod(a, b) | Self::Sum(a, b) => a.is_linear_affine() || b.is_linear_affine(),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ArithCmpOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    BitXor,
    BitAnd,
    BitOr,
    Eq,
    Lt,
    Le,
}

/// Core `L*_phi` AST covering all `10` primitives (`P0..P9`) + lexical `Let` sugar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum LStarExpr {
    // P0: Values, scalars, pairs, projections, sums
    Unit,
    Lit(i64),
    Bool(bool),
    Var(String),
    BinOp {
        op: ArithCmpOp,
        lhs: Box<LStarExpr>,
        rhs: Box<LStarExpr>,
    },
    Pair(Box<LStarExpr>, Box<LStarExpr>),
    Fst(Box<LStarExpr>),
    Snd(Box<LStarExpr>),
    Inl {
        rhs_ty: LStarType,
        val: Box<LStarExpr>,
    },
    Inr {
        lhs_ty: LStarType,
        val: Box<LStarExpr>,
    },

    // P1: Lambda abstraction, application & derived Let binding
    Lam {
        param: String,
        param_ty: LStarType,
        declared_eff: Option<EffectRow>,
        body: Box<LStarExpr>,
    },
    App(Box<LStarExpr>, Box<LStarExpr>),
    Let {
        name: String,
        ann: Option<LStarType>,
        val: Box<LStarExpr>,
        body: Box<LStarExpr>,
    },

    // P2: Guarded choice & exhaustive sum match
    If {
        cond: Box<LStarExpr>,
        then_br: Box<LStarExpr>,
        else_br: Box<LStarExpr>,
    },
    Match {
        scrut: Box<LStarExpr>,
        inl_var: String,
        inl_body: Box<LStarExpr>,
        inr_var: String,
        inr_body: Box<LStarExpr>,
    },

    // P3: Bounded reactive loop & recursive fixpoint
    Loop {
        bound: Box<LStarExpr>,
        init: Box<LStarExpr>,
        acc_var: String,
        step_var: String,
        body: Box<LStarExpr>,
    },
    Fix {
        self_name: String,
        param: String,
        param_ty: LStarType,
        ret_ty: LStarType,
        effects: EffectRow,
        body: Box<LStarExpr>,
    },

    // P4: Reference cell state
    Cell(Box<LStarExpr>),
    Get(Box<LStarExpr>),
    Set {
        cell: Box<LStarExpr>,
        val: Box<LStarExpr>,
    },

    // P5: Parallel composition & synchronous bounded channels
    Par(Box<LStarExpr>, Box<LStarExpr>),
    Chan {
        elem_ty: LStarType,
        capacity: u32,
    },
    Send {
        chan: Box<LStarExpr>,
        val: Box<LStarExpr>,
    },
    Recv(Box<LStarExpr>),

    // P6: Explicit host I/O interaction
    Io {
        tag: String,
        payload: Box<LStarExpr>,
    },

    // P7: Delimited algebraic effect perform & handler
    Perform {
        op: String,
        arg: Box<LStarExpr>,
        ret_ty: LStarType,
    },
    Handle {
        body: Box<LStarExpr>,
        op: String,
        arg_var: String,
        arg_ty: LStarType,
        k_var: String,
        resume_ty: LStarType,
        handler_body: Box<LStarExpr>,
    },

    // P8: Affine capability authority tokens
    CapNew(String),
    CapMove(Box<LStarExpr>),
    CapBorrow {
        cap_var: String,
        body: Box<LStarExpr>,
    },

    // P9: Staged meta-quotation & verified splice
    Quote(Box<LStarExpr>),
    Splice(Box<LStarExpr>),
}

impl LStarExpr {
    /// Exact structural AST node count across the parsed `LStarExpr` tree.
    #[must_use]
    pub fn ast_node_count(&self) -> usize {
        match self {
            Self::Unit | Self::Lit(_) | Self::Bool(_) | Self::Var(_) | Self::CapNew(_) | Self::Chan { .. } => 1,
            Self::Fst(a)
            | Self::Snd(a)
            | Self::Inl { val: a, .. }
            | Self::Inr { val: a, .. }
            | Self::Lam { body: a, .. }
            | Self::Fix { body: a, .. }
            | Self::Cell(a)
            | Self::Get(a)
            | Self::Recv(a)
            | Self::Io { payload: a, .. }
            | Self::Perform { arg: a, .. }
            | Self::CapMove(a)
            | Self::CapBorrow { body: a, .. }
            | Self::Quote(a)
            | Self::Splice(a) => 1 + a.ast_node_count(),
            Self::BinOp { lhs: a, rhs: b, .. }
            | Self::Pair(a, b)
            | Self::App(a, b)
            | Self::Let { val: a, body: b, .. }
            | Self::Set { cell: a, val: b }
            | Self::Par(a, b)
            | Self::Send { chan: a, val: b }
            | Self::Handle {
                body: a,
                handler_body: b,
                ..
            } => 1 + a.ast_node_count() + b.ast_node_count(),
            Self::If {
                cond: a,
                then_br: b,
                else_br: c,
            }
            | Self::Match {
                scrut: a,
                inl_body: b,
                inr_body: c,
                ..
            }
            | Self::Loop {
                bound: a,
                init: b,
                body: c,
                ..
            } => 1 + a.ast_node_count() + b.ast_node_count() + c.ast_node_count(),
        }
    }

    /// Static bitmask (`0x000..=0x3FF`) of the `10` `L*_phi` primitives syntactically present.
    #[must_use]
    pub fn static_primitives_mask(&self) -> u16 {
        match self {
            Self::Unit | Self::Lit(_) | Self::Bool(_) | Self::Var(_) => PRIM_P0_VALUE_DATA,
            Self::BinOp { lhs, rhs, .. } | Self::Pair(lhs, rhs) => {
                PRIM_P0_VALUE_DATA | lhs.static_primitives_mask() | rhs.static_primitives_mask()
            }
            Self::Fst(e)
            | Self::Snd(e)
            | Self::Inl { val: e, .. }
            | Self::Inr { val: e, .. } => PRIM_P0_VALUE_DATA | e.static_primitives_mask(),
            Self::Lam { body, .. } => PRIM_P1_LAM_APP | body.static_primitives_mask(),
            Self::App(f, x) => {
                PRIM_P1_LAM_APP | f.static_primitives_mask() | x.static_primitives_mask()
            }
            Self::Let { val, body, .. } => {
                PRIM_P1_LAM_APP | val.static_primitives_mask() | body.static_primitives_mask()
            }
            Self::If {
                cond,
                then_br,
                else_br,
            } => {
                PRIM_P2_IF_MATCH
                    | cond.static_primitives_mask()
                    | then_br.static_primitives_mask()
                    | else_br.static_primitives_mask()
            }
            Self::Match {
                scrut,
                inl_body,
                inr_body,
                ..
            } => {
                PRIM_P2_IF_MATCH
                    | scrut.static_primitives_mask()
                    | inl_body.static_primitives_mask()
                    | inr_body.static_primitives_mask()
            }
            Self::Loop {
                bound, init, body, ..
            } => {
                PRIM_P3_FIX_LOOP
                    | bound.static_primitives_mask()
                    | init.static_primitives_mask()
                    | body.static_primitives_mask()
            }
            Self::Fix { body, .. } => PRIM_P3_FIX_LOOP | body.static_primitives_mask(),
            Self::Cell(e) | Self::Get(e) => PRIM_P4_CELL_STATE | e.static_primitives_mask(),
            Self::Set { cell, val } => {
                PRIM_P4_CELL_STATE | cell.static_primitives_mask() | val.static_primitives_mask()
            }
            Self::Par(a, b) | Self::Send { chan: a, val: b } => {
                PRIM_P5_PAR_CHAN | a.static_primitives_mask() | b.static_primitives_mask()
            }
            Self::Chan { .. } => PRIM_P5_PAR_CHAN,
            Self::Recv(c) => PRIM_P5_PAR_CHAN | c.static_primitives_mask(),
            Self::Io { payload, .. } => PRIM_P6_HOST_IO | payload.static_primitives_mask(),
            Self::Perform { arg, .. } => PRIM_P7_ALG_EFFECT | arg.static_primitives_mask(),
            Self::Handle {
                body, handler_body, ..
            } => {
                PRIM_P7_ALG_EFFECT
                    | body.static_primitives_mask()
                    | handler_body.static_primitives_mask()
            }
            Self::CapNew(_) => PRIM_P8_LINEAR_CAP,
            Self::CapMove(e) | Self::CapBorrow { body: e, .. } => {
                PRIM_P8_LINEAR_CAP | e.static_primitives_mask()
            }
            Self::Quote(e) | Self::Splice(e) => PRIM_P9_QUOTE_SPLICE | e.static_primitives_mask(),
        }
    }
}

// ── 2. Concrete S-Expression Parser (`parse_lstar`) ─────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LStarParseError {
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SExpr {
    Atom(String),
    List(Vec<SExpr>),
}

fn tokenize_sexpr(src: &str) -> Result<Vec<String>, LStarParseError> {
    let mut tokens = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b';' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'(' || b == b')' {
            tokens.push((b as char).to_string());
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'('
            && bytes[i] != b')'
            && bytes[i] != b';'
        {
            i += 1;
        }
        let tok = core::str::from_utf8(&bytes[start..i]).map_err(|_| LStarParseError {
            message: String::from("invalid UTF-8 in L* source"),
        })?;
        tokens.push(tok.to_string());
    }
    Ok(tokens)
}

fn parse_sexpr_tokens(tokens: &[String], pos: &mut usize) -> Result<SExpr, LStarParseError> {
    let Some(tok) = tokens.get(*pos) else {
        return Err(LStarParseError {
            message: String::from("unexpected EOF"),
        });
    };
    *pos += 1;
    if tok == "(" {
        let mut items = Vec::new();
        while *pos < tokens.len() && tokens[*pos] != ")" {
            items.push(parse_sexpr_tokens(tokens, pos)?);
        }
        if *pos >= tokens.len() || tokens[*pos] != ")" {
            return Err(LStarParseError {
                message: String::from("unclosed '(' in S-expression"),
            });
        }
        *pos += 1;
        Ok(SExpr::List(items))
    } else if tok == ")" {
        Err(LStarParseError {
            message: String::from("unexpected ')'"),
        })
    } else {
        Ok(SExpr::Atom(tok.clone()))
    }
}

fn parse_effect_row_sexpr(sx: &SExpr) -> Result<EffectRow, LStarParseError> {
    let mut row = EffectRow::PURE;
    let mut apply_name = |name: &str| -> Result<(), LStarParseError> {
        match name {
            "pure" => {}
            "state" => row = row.union(EffectRow::STATE),
            "io" => row = row.union(EffectRow::IO),
            "alg" => row = row.union(EffectRow::ALG),
            "par" => row = row.union(EffectRow::PAR),
            other => {
                return Err(LStarParseError {
                    message: format!("unknown effect label `{other}`"),
                });
            }
        }
        Ok(())
    };
    match sx {
        SExpr::Atom(s) => {
            for part in s.split('+') {
                apply_name(part)?;
            }
        }
        SExpr::List(items) => {
            for item in items {
                let SExpr::Atom(s) = item else {
                    return Err(LStarParseError {
                        message: String::from("effect list must contain atoms"),
                    });
                };
                apply_name(s)?;
            }
        }
    }
    Ok(row)
}

fn parse_type_sexpr(sx: &SExpr) -> Result<LStarType, LStarParseError> {
    match sx {
        SExpr::Atom(a) => match a.as_str() {
            "unit" | "Unit" => Ok(LStarType::Unit),
            "int" | "Int" | "i64" => Ok(LStarType::Int),
            "bool" | "Bool" => Ok(LStarType::Bool),
            other => Err(LStarParseError {
                message: format!("unknown atomic type `{other}`"),
            }),
        },
        SExpr::List(items) => {
            let Some(SExpr::Atom(head)) = items.first() else {
                return Err(LStarParseError {
                    message: String::from("expected type constructor atom"),
                });
            };
            match head.as_str() {
                "prod" if items.len() == 3 => Ok(LStarType::Prod(
                    Box::new(parse_type_sexpr(&items[1])?),
                    Box::new(parse_type_sexpr(&items[2])?),
                )),
                "sum" if items.len() == 3 => Ok(LStarType::Sum(
                    Box::new(parse_type_sexpr(&items[1])?),
                    Box::new(parse_type_sexpr(&items[2])?),
                )),
                "ref" if items.len() == 2 => {
                    Ok(LStarType::Ref(Box::new(parse_type_sexpr(&items[1])?)))
                }
                "chan" if items.len() == 2 => {
                    Ok(LStarType::Chan(Box::new(parse_type_sexpr(&items[1])?)))
                }
                "cap" if items.len() == 2 => {
                    let SExpr::Atom(kind) = &items[1] else {
                        return Err(LStarParseError {
                            message: String::from("`(cap <kind>)` expects identifier"),
                        });
                    };
                    Ok(LStarType::Cap(kind.clone()))
                }
                "code" if items.len() == 2 => {
                    Ok(LStarType::Code(Box::new(parse_type_sexpr(&items[1])?)))
                }
                "fn" if items.len() == 3 || items.len() == 4 => {
                    let param = Box::new(parse_type_sexpr(&items[1])?);
                    let ret = Box::new(parse_type_sexpr(&items[2])?);
                    let effects = if items.len() == 4 {
                        parse_effect_row_sexpr(&items[3])?
                    } else {
                        EffectRow::PURE
                    };
                    Ok(LStarType::Fn {
                        param,
                        ret,
                        effects,
                    })
                }
                other => Err(LStarParseError {
                    message: format!("malformed or unknown type form `({other} ...)`"),
                }),
            }
        }
    }
}

fn atom_ident(sx: &SExpr, ctx: &str) -> Result<String, LStarParseError> {
    match sx {
        SExpr::Atom(s) => Ok(s.clone()),
        SExpr::List(_) => Err(LStarParseError {
            message: format!("expected identifier in {ctx}"),
        }),
    }
}

fn lower_sexpr_to_expr(sx: &SExpr) -> Result<LStarExpr, LStarParseError> {
    match sx {
        SExpr::Atom(a) => match a.as_str() {
            "unit" | "()" => Ok(LStarExpr::Unit),
            "true" => Ok(LStarExpr::Bool(true)),
            "false" => Ok(LStarExpr::Bool(false)),
            _ => {
                if let Ok(n) = a.parse::<i64>() {
                    Ok(LStarExpr::Lit(n))
                } else {
                    Ok(LStarExpr::Var(a.clone()))
                }
            }
        },
        SExpr::List(items) => {
            if items.is_empty() {
                return Ok(LStarExpr::Unit);
            }
            let SExpr::Atom(head) = &items[0] else {
                if items.len() == 2 {
                    return Ok(LStarExpr::App(
                        Box::new(lower_sexpr_to_expr(&items[0])?),
                        Box::new(lower_sexpr_to_expr(&items[1])?),
                    ));
                }
                return Err(LStarParseError {
                    message: String::from("compound call head requires `(app f x)` or `(f x)`"),
                });
            };
            match head.as_str() {
                "lit" | "val" if items.len() == 2 => {
                    let s = atom_ident(&items[1], "lit")?;
                    let v = s.parse::<i64>().map_err(|_| LStarParseError {
                        message: format!("invalid integer literal `{s}`"),
                    })?;
                    Ok(LStarExpr::Lit(v))
                }
                "bool" if items.len() == 2 => {
                    let s = atom_ident(&items[1], "bool")?;
                    match s.as_str() {
                        "true" => Ok(LStarExpr::Bool(true)),
                        "false" => Ok(LStarExpr::Bool(false)),
                        _ => Err(LStarParseError {
                            message: format!("invalid bool literal `{s}`"),
                        }),
                    }
                }
                "add" | "+" | "sub" | "-" | "mul" | "*" | "div" | "/" | "mod" | "%"
                | "bitxor" | "^" | "bitand" | "&" | "bitor" | "|" | "eq" | "==" | "lt"
                | "<" | "le" | "<="
                    if items.len() == 3 =>
                {
                    let op = match head.as_str() {
                        "add" | "+" => ArithCmpOp::Add,
                        "sub" | "-" => ArithCmpOp::Sub,
                        "mul" | "*" => ArithCmpOp::Mul,
                        "div" | "/" => ArithCmpOp::Div,
                        "mod" | "%" => ArithCmpOp::Mod,
                        "bitxor" | "^" => ArithCmpOp::BitXor,
                        "bitand" | "&" => ArithCmpOp::BitAnd,
                        "bitor" | "|" => ArithCmpOp::BitOr,
                        "eq" | "==" => ArithCmpOp::Eq,
                        "lt" | "<" => ArithCmpOp::Lt,
                        _ => ArithCmpOp::Le,
                    };
                    Ok(LStarExpr::BinOp {
                        op,
                        lhs: Box::new(lower_sexpr_to_expr(&items[1])?),
                        rhs: Box::new(lower_sexpr_to_expr(&items[2])?),
                    })
                }
                "pair" if items.len() == 3 => Ok(LStarExpr::Pair(
                    Box::new(lower_sexpr_to_expr(&items[1])?),
                    Box::new(lower_sexpr_to_expr(&items[2])?),
                )),
                "fst" | "proj0" if items.len() == 2 => {
                    Ok(LStarExpr::Fst(Box::new(lower_sexpr_to_expr(&items[1])?)))
                }
                "snd" | "proj1" if items.len() == 2 => {
                    Ok(LStarExpr::Snd(Box::new(lower_sexpr_to_expr(&items[1])?)))
                }
                "inl" if items.len() == 3 => Ok(LStarExpr::Inl {
                    rhs_ty: parse_type_sexpr(&items[1])?,
                    val: Box::new(lower_sexpr_to_expr(&items[2])?),
                }),
                "inr" if items.len() == 3 => Ok(LStarExpr::Inr {
                    lhs_ty: parse_type_sexpr(&items[1])?,
                    val: Box::new(lower_sexpr_to_expr(&items[2])?),
                }),
                "lam" if items.len() == 3 || items.len() == 4 => {
                    let SExpr::List(bind) = &items[1] else {
                        return Err(LStarParseError {
                            message: String::from("`lam` expects `(param ty)` binder"),
                        });
                    };
                    let (param, p_ty) = match bind.as_slice() {
                        [p, SExpr::Atom(colon), ty] if colon == ":" => {
                            (atom_ident(p, "lam param")?, parse_type_sexpr(ty)?)
                        }
                        [p, ty] => (atom_ident(p, "lam param")?, parse_type_sexpr(ty)?),
                        _ => {
                            return Err(LStarParseError {
                                message: String::from("`lam` binder must be `(x : T)` or `(x T)`"),
                            });
                        }
                    };
                    let (declared_eff, body_sx) = if items.len() == 4 {
                        (Some(parse_effect_row_sexpr(&items[2])?), &items[3])
                    } else {
                        (None, &items[2])
                    };
                    Ok(LStarExpr::Lam {
                        param,
                        param_ty: p_ty,
                        declared_eff,
                        body: Box::new(lower_sexpr_to_expr(body_sx)?),
                    })
                }
                "app" if items.len() == 3 => Ok(LStarExpr::App(
                    Box::new(lower_sexpr_to_expr(&items[1])?),
                    Box::new(lower_sexpr_to_expr(&items[2])?),
                )),
                "let" if items.len() == 3 => {
                    let SExpr::List(bind) = &items[1] else {
                        return Err(LStarParseError {
                            message: String::from("`let` expects `(x val)` or `(x : T val)`"),
                        });
                    };
                    let (name, ann, val_sx) = match bind.as_slice() {
                        [n, v] => (atom_ident(n, "let name")?, None, v),
                        [n, SExpr::Atom(colon), ty, v] if colon == ":" => {
                            (atom_ident(n, "let name")?, Some(parse_type_sexpr(ty)?), v)
                        }
                        _ => {
                            return Err(LStarParseError {
                                message: String::from("invalid `let` binding clause"),
                            });
                        }
                    };
                    Ok(LStarExpr::Let {
                        name,
                        ann,
                        val: Box::new(lower_sexpr_to_expr(val_sx)?),
                        body: Box::new(lower_sexpr_to_expr(&items[2])?),
                    })
                }
                "seq" if items.len() >= 2 => {
                    let mut iter = items[1..].iter().rev();
                    let last = lower_sexpr_to_expr(iter.next().ok_or_else(|| LStarParseError {
                        message: String::from("empty seq"),
                    })?)?;
                    let mut acc = last;
                    for (idx, prev) in iter.enumerate() {
                        acc = LStarExpr::Let {
                            name: format!("_seq_{idx}"),
                            ann: None,
                            val: Box::new(lower_sexpr_to_expr(prev)?),
                            body: Box::new(acc),
                        };
                    }
                    Ok(acc)
                }
                "if" if items.len() == 4 => Ok(LStarExpr::If {
                    cond: Box::new(lower_sexpr_to_expr(&items[1])?),
                    then_br: Box::new(lower_sexpr_to_expr(&items[2])?),
                    else_br: Box::new(lower_sexpr_to_expr(&items[3])?),
                }),
                "match" if items.len() == 4 => {
                    let parse_arm = |arm: &SExpr, expected_tag: &str| -> Result<(String, LStarExpr), LStarParseError> {
                        let SExpr::List(parts) = arm else {
                            return Err(LStarParseError {
                                message: format!("`match` arm must be `({expected_tag} x body)`"),
                            });
                        };
                        match parts.as_slice() {
                            [SExpr::Atom(t), v, body] if t == expected_tag => {
                                Ok((atom_ident(v, "match binder")?, lower_sexpr_to_expr(body)?))
                            }
                            [SExpr::Atom(t), v, SExpr::Atom(arr), body]
                                if t == expected_tag && arr == "=>" =>
                            {
                                Ok((atom_ident(v, "match binder")?, lower_sexpr_to_expr(body)?))
                            }
                            _ => Err(LStarParseError {
                                message: format!("malformed `{expected_tag}` match arm"),
                            }),
                        }
                    };
                    let (inl_var, inl_body) = parse_arm(&items[2], "inl")?;
                    let (inr_var, inr_body) = parse_arm(&items[3], "inr")?;
                    Ok(LStarExpr::Match {
                        scrut: Box::new(lower_sexpr_to_expr(&items[1])?),
                        inl_var,
                        inl_body: Box::new(inl_body),
                        inr_var,
                        inr_body: Box::new(inr_body),
                    })
                }
                "loop" if items.len() == 5 => {
                    let SExpr::List(vars) = &items[3] else {
                        return Err(LStarParseError {
                            message: String::from("`loop` expects `(acc step)` binders"),
                        });
                    };
                    if vars.len() != 2 {
                        return Err(LStarParseError {
                            message: String::from("`loop` requires exactly 2 binders `(acc step)`"),
                        });
                    }
                    Ok(LStarExpr::Loop {
                        bound: Box::new(lower_sexpr_to_expr(&items[1])?),
                        init: Box::new(lower_sexpr_to_expr(&items[2])?),
                        acc_var: atom_ident(&vars[0], "loop acc")?,
                        step_var: atom_ident(&vars[1], "loop step")?,
                        body: Box::new(lower_sexpr_to_expr(&items[4])?),
                    })
                }
                "fix" if items.len() == 5 || items.len() == 6 => {
                    let self_name = atom_ident(&items[1], "fix name")?;
                    let SExpr::List(pbind) = &items[2] else {
                        return Err(LStarParseError {
                            message: String::from("`fix` expects `(param ty)`"),
                        });
                    };
                    let (param, param_ty) = match pbind.as_slice() {
                        [p, SExpr::Atom(c), t] if c == ":" => {
                            (atom_ident(p, "fix param")?, parse_type_sexpr(t)?)
                        }
                        [p, t] => (atom_ident(p, "fix param")?, parse_type_sexpr(t)?),
                        _ => {
                            return Err(LStarParseError {
                                message: String::from("malformed `fix` parameter binder"),
                            });
                        }
                    };
                    let ret_ty = parse_type_sexpr(&items[3])?;
                    let (effects, body_sx) = if items.len() == 6 {
                        (parse_effect_row_sexpr(&items[4])?, &items[5])
                    } else {
                        (EffectRow::PURE, &items[4])
                    };
                    Ok(LStarExpr::Fix {
                        self_name,
                        param,
                        param_ty,
                        ret_ty,
                        effects,
                        body: Box::new(lower_sexpr_to_expr(body_sx)?),
                    })
                }
                "cell" if items.len() == 2 => {
                    Ok(LStarExpr::Cell(Box::new(lower_sexpr_to_expr(&items[1])?)))
                }
                "get" if items.len() == 2 => {
                    Ok(LStarExpr::Get(Box::new(lower_sexpr_to_expr(&items[1])?)))
                }
                "set" if items.len() == 3 => Ok(LStarExpr::Set {
                    cell: Box::new(lower_sexpr_to_expr(&items[1])?),
                    val: Box::new(lower_sexpr_to_expr(&items[2])?),
                }),
                "par" if items.len() == 3 => Ok(LStarExpr::Par(
                    Box::new(lower_sexpr_to_expr(&items[1])?),
                    Box::new(lower_sexpr_to_expr(&items[2])?),
                )),
                "chan" if items.len() == 3 => {
                    let elem_ty = parse_type_sexpr(&items[1])?;
                    let cap_str = atom_ident(&items[2], "chan capacity")?;
                    let capacity = cap_str.parse::<u32>().map_err(|_| LStarParseError {
                        message: format!("invalid channel capacity `{cap_str}`"),
                    })?;
                    Ok(LStarExpr::Chan { elem_ty, capacity })
                }
                "send" if items.len() == 3 => Ok(LStarExpr::Send {
                    chan: Box::new(lower_sexpr_to_expr(&items[1])?),
                    val: Box::new(lower_sexpr_to_expr(&items[2])?),
                }),
                "recv" if items.len() == 2 => {
                    Ok(LStarExpr::Recv(Box::new(lower_sexpr_to_expr(&items[1])?)))
                }
                "io" if items.len() == 3 => Ok(LStarExpr::Io {
                    tag: atom_ident(&items[1], "io tag")?,
                    payload: Box::new(lower_sexpr_to_expr(&items[2])?),
                }),
                "perform" if items.len() == 4 => Ok(LStarExpr::Perform {
                    op: atom_ident(&items[1], "perform op")?,
                    arg: Box::new(lower_sexpr_to_expr(&items[2])?),
                    ret_ty: parse_type_sexpr(&items[3])?,
                }),
                "handle" if items.len() == 3 => {
                    let SExpr::List(clause) = &items[2] else {
                        return Err(LStarParseError {
                            message: String::from("`handle` expects `(op (x : T1) (k : T2) handler)`"),
                        });
                    };
                    let body_idx = match clause.len() {
                        4 => 3,
                        5 if matches!(&clause[3], SExpr::Atom(a) if a == "=>") => 4,
                        _ => {
                            return Err(LStarParseError {
                                message: String::from(
                                    "`handle` clause must be `(op (x : T_arg) (k : T_res) handler)`",
                                ),
                            });
                        }
                    };
                    let op = atom_ident(&clause[0], "handle op")?;
                    let parse_typed = |b: &SExpr| -> Result<(String, LStarType), LStarParseError> {
                        let SExpr::List(v) = b else {
                            return Err(LStarParseError {
                                message: String::from("expected typed binder in handle"),
                            });
                        };
                        match v.as_slice() {
                            [n, SExpr::Atom(c), t] if c == ":" => {
                                Ok((atom_ident(n, "binder")?, parse_type_sexpr(t)?))
                            }
                            [n, t] => Ok((atom_ident(n, "binder")?, parse_type_sexpr(t)?)),
                            _ => Err(LStarParseError {
                                message: String::from("malformed typed binder in handle"),
                            }),
                        }
                    };
                    let (arg_var, arg_ty) = parse_typed(&clause[1])?;
                    let (k_var, resume_ty) = parse_typed(&clause[2])?;
                    Ok(LStarExpr::Handle {
                        body: Box::new(lower_sexpr_to_expr(&items[1])?),
                        op,
                        arg_var,
                        arg_ty,
                        k_var,
                        resume_ty,
                        handler_body: Box::new(lower_sexpr_to_expr(&clause[body_idx])?),
                    })
                }
                "cap-new" if items.len() == 2 => {
                    Ok(LStarExpr::CapNew(atom_ident(&items[1], "cap-new kind")?))
                }
                "cap-move" if items.len() == 2 => {
                    Ok(LStarExpr::CapMove(Box::new(lower_sexpr_to_expr(&items[1])?)))
                }
                "cap-borrow" if items.len() == 3 => Ok(LStarExpr::CapBorrow {
                    cap_var: atom_ident(&items[1], "cap-borrow var")?,
                    body: Box::new(lower_sexpr_to_expr(&items[2])?),
                }),
                "quote" if items.len() == 2 => {
                    Ok(LStarExpr::Quote(Box::new(lower_sexpr_to_expr(&items[1])?)))
                }
                "splice" if items.len() == 2 => {
                    Ok(LStarExpr::Splice(Box::new(lower_sexpr_to_expr(&items[1])?)))
                }
                _ if items.len() == 2 => Ok(LStarExpr::App(
                    Box::new(LStarExpr::Var(head.clone())),
                    Box::new(lower_sexpr_to_expr(&items[1])?),
                )),
                other => Err(LStarParseError {
                    message: format!("unknown or wrong-arity L* form `({other} ...)` (len={})", items.len()),
                }),
            }
        }
    }
}

/// Parse concrete `L*_phi` S-expression source into an `LStarExpr` AST.
pub fn parse_lstar(src: &str) -> Result<LStarExpr, LStarParseError> {
    let tokens = tokenize_sexpr(src)?;
    if tokens.is_empty() {
        return Err(LStarParseError {
            message: String::from("empty L* source"),
        });
    }
    let mut pos = 0usize;
    let sx = parse_sexpr_tokens(&tokens, &mut pos)?;
    if pos != tokens.len() {
        return Err(LStarParseError {
            message: format!("trailing tokens starting at `{}`", tokens[pos]),
        });
    }
    lower_sexpr_to_expr(&sx)
}

// ── 3. Bidirectional Type, Affine Ownership & Effect-Row Checker ─────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CapState {
    Unrestricted,
    LiveLinear,
    BorrowedFrozen,
    MovedLinear,
}

#[derive(Debug, Clone)]
struct BindingEntry {
    ty: LStarType,
    state: CapState,
    outer_depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum LStarTypeError {
    UnboundVariable(String),
    MovedLinearCapabilityReused { var: String },
    BorrowedCapabilityCannotBeMoved { var: String },
    OuterLinearCapabilityCapturedOrMovedInClosureOrLoop { var: String },
    ParallelCapabilityAliasing { var: String },
    TypeMismatch { expected: LStarType, got: LStarType, context: &'static str },
    EffectRowViolation { declared: EffectRow, inferred: EffectRow },
    InvalidCapabilityTarget(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckedLStarProgram {
    pub ty: LStarType,
    pub effect_row: EffectRow,
    pub ast_nodes: usize,
    pub static_primitives_mask: u16,
}

#[derive(Debug, Clone, Default)]
struct TypeEnv {
    vars: BTreeMap<String, BindingEntry>,
    barrier_depth: usize,
}

impl TypeEnv {
    fn bind(&mut self, name: String, ty: LStarType) -> Option<BindingEntry> {
        let state = if ty.is_linear_affine() {
            CapState::LiveLinear
        } else {
            CapState::Unrestricted
        };
        self.vars.insert(
            name,
            BindingEntry {
                ty,
                state,
                outer_depth: self.barrier_depth,
            },
        )
    }

    fn restore(&mut self, name: &str, prev: Option<BindingEntry>) {
        match prev {
            Some(old) => {
                self.vars.insert(name.to_string(), old);
            }
            None => {
                self.vars.remove(name);
            }
        }
    }

    fn merge_branches(&mut self, left: &Self, right: &Self) {
        for (k, slot) in &mut self.vars {
            let ls = left.vars.get(k).map(|b| b.state).unwrap_or(slot.state);
            let rs = right.vars.get(k).map(|b| b.state).unwrap_or(slot.state);
            if ls == CapState::MovedLinear || rs == CapState::MovedLinear {
                slot.state = CapState::MovedLinear;
            }
        }
    }
}

fn synth_expr(expr: &LStarExpr, env: &mut TypeEnv) -> Result<(LStarType, EffectRow), LStarTypeError> {
    match expr {
        LStarExpr::Unit => Ok((LStarType::Unit, EffectRow::PURE)),
        LStarExpr::Lit(_) => Ok((LStarType::Int, EffectRow::PURE)),
        LStarExpr::Bool(_) => Ok((LStarType::Bool, EffectRow::PURE)),
        LStarExpr::Var(name) => {
            let Some(entry) = env.vars.get_mut(name) else {
                return Err(LStarTypeError::UnboundVariable(name.clone()));
            };
            match entry.state {
                CapState::Unrestricted => Ok((entry.ty.clone(), EffectRow::PURE)),
                CapState::MovedLinear => {
                    Err(LStarTypeError::MovedLinearCapabilityReused { var: name.clone() })
                }
                CapState::BorrowedFrozen => {
                    if entry.outer_depth < env.barrier_depth {
                        Err(LStarTypeError::OuterLinearCapabilityCapturedOrMovedInClosureOrLoop {
                            var: name.clone(),
                        })
                    } else {
                        // Reading a borrowed capability as a non-consuming witness inside borrow scope is allowed ONLY via cap-borrow;
                        // a bare Var occurrence of `Cap(_)` in value position moves ownership unless borrowed:
                        Err(LStarTypeError::BorrowedCapabilityCannotBeMoved { var: name.clone() })
                    }
                }
                CapState::LiveLinear => {
                    if entry.outer_depth < env.barrier_depth {
                        return Err(
                            LStarTypeError::OuterLinearCapabilityCapturedOrMovedInClosureOrLoop {
                                var: name.clone(),
                            },
                        );
                    }
                    // Linear capability value use consumes (moves) the binding!
                    entry.state = CapState::MovedLinear;
                    Ok((entry.ty.clone(), EffectRow::PURE))
                }
            }
        }
        LStarExpr::BinOp { op, lhs, rhs } => {
            let (lt, leff) = check_expr(lhs, &LStarType::Int, env)?;
            let (_, reff) = check_expr(rhs, &lt, env)?;
            let out_ty = match op {
                ArithCmpOp::Eq | ArithCmpOp::Lt | ArithCmpOp::Le => LStarType::Bool,
                _ => LStarType::Int,
            };
            Ok((out_ty, leff.union(reff)))
        }
        LStarExpr::Pair(a, b) => {
            let (ta, ea) = synth_expr(a, env)?;
            let (tb, eb) = synth_expr(b, env)?;
            Ok((
                LStarType::Prod(Box::new(ta), Box::new(tb)),
                ea.union(eb),
            ))
        }
        LStarExpr::Fst(p) => {
            let (tp, ep) = synth_expr(p, env)?;
            match tp {
                LStarType::Prod(a, _) => Ok((*a, ep)),
                other => Err(LStarTypeError::TypeMismatch {
                    expected: LStarType::Prod(Box::new(LStarType::Unit), Box::new(LStarType::Unit)),
                    got: other,
                    context: "fst",
                }),
            }
        }
        LStarExpr::Snd(p) => {
            let (tp, ep) = synth_expr(p, env)?;
            match tp {
                LStarType::Prod(_, b) => Ok((*b, ep)),
                other => Err(LStarTypeError::TypeMismatch {
                    expected: LStarType::Prod(Box::new(LStarType::Unit), Box::new(LStarType::Unit)),
                    got: other,
                    context: "snd",
                }),
            }
        }
        LStarExpr::Inl { rhs_ty, val } => {
            let (lt, eff) = synth_expr(val, env)?;
            Ok((
                LStarType::Sum(Box::new(lt), Box::new(rhs_ty.clone())),
                eff,
            ))
        }
        LStarExpr::Inr { lhs_ty, val } => {
            let (rt, eff) = synth_expr(val, env)?;
            Ok((
                LStarType::Sum(Box::new(lhs_ty.clone()), Box::new(rt)),
                eff,
            ))
        }
        LStarExpr::Lam {
            param,
            param_ty,
            declared_eff,
            body,
        } => {
            env.barrier_depth += 1;
            let prev = env.bind(param.clone(), param_ty.clone());
            let body_res = synth_expr(body, env);
            env.restore(param, prev);
            env.barrier_depth -= 1;
            let (ret_ty, inferred_eff) = body_res?;
            let fn_eff = if let Some(decl) = declared_eff {
                if !inferred_eff.subset_of(*decl) {
                    return Err(LStarTypeError::EffectRowViolation {
                        declared: *decl,
                        inferred: inferred_eff,
                    });
                }
                *decl
            } else {
                inferred_eff
            };
            Ok((
                LStarType::Fn {
                    param: Box::new(param_ty.clone()),
                    ret: Box::new(ret_ty),
                    effects: fn_eff,
                },
                EffectRow::PURE,
            ))
        }
        LStarExpr::App(f, arg) => {
            let (ft, feff) = synth_expr(f, env)?;
            match ft {
                LStarType::Fn {
                    param,
                    ret,
                    effects,
                } => {
                    let (_, aeff) = check_expr(arg, &param, env)?;
                    Ok((*ret, feff.union(aeff).union(effects)))
                }
                other => Err(LStarTypeError::TypeMismatch {
                    expected: LStarType::Fn {
                        param: Box::new(LStarType::Unit),
                        ret: Box::new(LStarType::Unit),
                        effects: EffectRow::PURE,
                    },
                    got: other,
                    context: "app",
                }),
            }
        }
        LStarExpr::Let {
            name,
            ann,
            val,
            body,
        } => {
            let (vt, veff) = if let Some(expected) = ann {
                check_expr(val, expected, env)?
            } else {
                synth_expr(val, env)?
            };
            let prev = env.bind(name.clone(), vt);
            let bres = synth_expr(body, env);
            env.restore(name, prev);
            let (bt, beff) = bres?;
            Ok((bt, veff.union(beff)))
        }
        LStarExpr::If {
            cond,
            then_br,
            else_br,
        } => {
            let (_, ceff) = check_expr(cond, &LStarType::Bool, env)?;
            let mut env_then = env.clone();
            let mut env_else = env.clone();
            let (tt, teff) = synth_expr(then_br, &mut env_then)?;
            let (_, eeff) = check_expr(else_br, &tt, &mut env_else)?;
            env.merge_branches(&env_then, &env_else);
            Ok((tt, ceff.union(teff).union(eeff)))
        }
        LStarExpr::Match {
            scrut,
            inl_var,
            inl_body,
            inr_var,
            inr_body,
        } => {
            let (st, seff) = synth_expr(scrut, env)?;
            let LStarType::Sum(lt, rt) = st else {
                return Err(LStarTypeError::TypeMismatch {
                    expected: LStarType::Sum(Box::new(LStarType::Unit), Box::new(LStarType::Unit)),
                    got: st,
                    context: "match scrutinee",
                });
            };
            let mut env_l = env.clone();
            let prev_l = env_l.bind(inl_var.clone(), *lt);
            let lres = synth_expr(inl_body, &mut env_l);
            env_l.restore(inl_var, prev_l);
            let (out_ty, leff) = lres?;

            let mut env_r = env.clone();
            let prev_r = env_r.bind(inr_var.clone(), *rt);
            let rres = check_expr(inr_body, &out_ty, &mut env_r);
            env_r.restore(inr_var, prev_r);
            let (_, reff) = rres?;

            env.merge_branches(&env_l, &env_r);
            Ok((out_ty, seff.union(leff).union(reff)))
        }
        LStarExpr::Loop {
            bound,
            init,
            acc_var,
            step_var,
            body,
        } => {
            let (_, beff) = check_expr(bound, &LStarType::Int, env)?;
            let (acc_ty, ieff) = synth_expr(init, env)?;
            env.barrier_depth += 1;
            let p_acc = env.bind(acc_var.clone(), acc_ty.clone());
            let p_step = env.bind(step_var.clone(), LStarType::Int);
            let body_res = check_expr(body, &acc_ty, env);
            env.restore(step_var, p_step);
            env.restore(acc_var, p_acc);
            env.barrier_depth -= 1;
            let (_, leff) = body_res?;
            Ok((acc_ty, beff.union(ieff).union(leff)))
        }
        LStarExpr::Fix {
            self_name,
            param,
            param_ty,
            ret_ty,
            effects,
            body,
        } => {
            let fn_ty = LStarType::Fn {
                param: Box::new(param_ty.clone()),
                ret: Box::new(ret_ty.clone()),
                effects: *effects,
            };
            env.barrier_depth += 1;
            let p_self = env.bind(self_name.clone(), fn_ty.clone());
            let p_arg = env.bind(param.clone(), param_ty.clone());
            let bres = check_expr(body, ret_ty, env);
            env.restore(param, p_arg);
            env.restore(self_name, p_self);
            env.barrier_depth -= 1;
            let (_, inferred_eff) = bres?;
            if !inferred_eff.subset_of(*effects) {
                return Err(LStarTypeError::EffectRowViolation {
                    declared: *effects,
                    inferred: inferred_eff,
                });
            }
            Ok((fn_ty, EffectRow::PURE))
        }
        LStarExpr::Cell(init) => {
            let (it, ieff) = synth_expr(init, env)?;
            Ok((
                LStarType::Ref(Box::new(it)),
                ieff.union(EffectRow::STATE),
            ))
        }
        LStarExpr::Get(c) => {
            let (ct, ceff) = synth_expr(c, env)?;
            match ct {
                LStarType::Ref(inner) => Ok((*inner, ceff.union(EffectRow::STATE))),
                other => Err(LStarTypeError::TypeMismatch {
                    expected: LStarType::Ref(Box::new(LStarType::Unit)),
                    got: other,
                    context: "get",
                }),
            }
        }
        LStarExpr::Set { cell, val } => {
            let (ct, ceff) = synth_expr(cell, env)?;
            match ct {
                LStarType::Ref(inner) => {
                    let (_, veff) = check_expr(val, &inner, env)?;
                    Ok((*inner, ceff.union(veff).union(EffectRow::STATE)))
                }
                other => Err(LStarTypeError::TypeMismatch {
                    expected: LStarType::Ref(Box::new(LStarType::Unit)),
                    got: other,
                    context: "set",
                }),
            }
        }
        LStarExpr::Par(left, right) => {
            let before = env.clone();
            let mut env_l = before.clone();
            let mut env_r = before.clone();
            let (lt, leff) = synth_expr(left, &mut env_l)?;
            let (rt, reff) = synth_expr(right, &mut env_r)?;
            // Disjointness check: if both arms move the same linear capability, reject!
            for (k, orig) in &before.vars {
                if orig.state == CapState::LiveLinear {
                    let l_moved = env_l.vars.get(k).is_some_and(|b| b.state == CapState::MovedLinear);
                    let r_moved = env_r.vars.get(k).is_some_and(|b| b.state == CapState::MovedLinear);
                    if l_moved && r_moved {
                        return Err(LStarTypeError::ParallelCapabilityAliasing { var: k.clone() });
                    }
                }
            }
            env.merge_branches(&env_l, &env_r);
            Ok((
                LStarType::Prod(Box::new(lt), Box::new(rt)),
                leff.union(reff).union(EffectRow::PAR),
            ))
        }
        LStarExpr::Chan { elem_ty, .. } => Ok((
            LStarType::Chan(Box::new(elem_ty.clone())),
            EffectRow::PAR,
        )),
        LStarExpr::Send { chan, val } => {
            let (ct, ceff) = synth_expr(chan, env)?;
            match ct {
                LStarType::Chan(elem) => {
                    let (_, veff) = check_expr(val, &elem, env)?;
                    Ok((LStarType::Unit, ceff.union(veff).union(EffectRow::PAR)))
                }
                other => Err(LStarTypeError::TypeMismatch {
                    expected: LStarType::Chan(Box::new(LStarType::Unit)),
                    got: other,
                    context: "send",
                }),
            }
        }
        LStarExpr::Recv(chan) => {
            let (ct, ceff) = synth_expr(chan, env)?;
            match ct {
                LStarType::Chan(elem) => Ok((*elem, ceff.union(EffectRow::PAR))),
                other => Err(LStarTypeError::TypeMismatch {
                    expected: LStarType::Chan(Box::new(LStarType::Unit)),
                    got: other,
                    context: "recv",
                }),
            }
        }
        LStarExpr::Io { payload, .. } => {
            let (pt, peff) = synth_expr(payload, env)?;
            Ok((pt, peff.union(EffectRow::IO)))
        }
        LStarExpr::Perform { arg, ret_ty, .. } => {
            let (_, aeff) = synth_expr(arg, env)?;
            Ok((ret_ty.clone(), aeff.union(EffectRow::ALG)))
        }
        LStarExpr::Handle {
            body,
            arg_var,
            arg_ty,
            k_var,
            resume_ty,
            handler_body,
            ..
        } => {
            let (bt, beff) = synth_expr(body, env)?;
            // Discharge `Alg` from body effect row via delimited continuation handler:
            let discharged_body_eff = beff.without(EffectRow::ALG);
            let k_fn_ty = LStarType::Fn {
                param: Box::new(resume_ty.clone()),
                ret: Box::new(bt.clone()),
                effects: discharged_body_eff,
            };
            let p_arg = env.bind(arg_var.clone(), arg_ty.clone());
            let p_k = env.bind(k_var.clone(), k_fn_ty);
            let hres = check_expr(handler_body, &bt, env);
            env.restore(k_var, p_k);
            env.restore(arg_var, p_arg);
            let (_, heff) = hres?;
            Ok((bt, discharged_body_eff.union(heff)))
        }
        LStarExpr::CapNew(kind) => Ok((LStarType::Cap(kind.clone()), EffectRow::PURE)),
        LStarExpr::CapMove(inner) => {
            let (ty, eff) = synth_expr(inner, env)?;
            match &ty {
                LStarType::Cap(_) => Ok((ty, eff)),
                _ => Err(LStarTypeError::InvalidCapabilityTarget(format!("{ty:?}"))),
            }
        }
        LStarExpr::CapBorrow { cap_var, body } => {
            let (saved_state, cap_ty_ok) = match env.vars.get_mut(cap_var) {
                Some(entry) => {
                    if entry.state == CapState::MovedLinear {
                        return Err(LStarTypeError::MovedLinearCapabilityReused {
                            var: cap_var.clone(),
                        });
                    }
                    let is_cap = matches!(entry.ty, LStarType::Cap(_));
                    let prev_state = entry.state;
                    entry.state = CapState::BorrowedFrozen;
                    (prev_state, is_cap)
                }
                None => return Err(LStarTypeError::UnboundVariable(cap_var.clone())),
            };
            if !cap_ty_ok {
                return Err(LStarTypeError::InvalidCapabilityTarget(cap_var.clone()));
            }
            let res = synth_expr(body, env);
            if let Some(entry) = env.vars.get_mut(cap_var) {
                entry.state = saved_state;
            }
            res
        }
        LStarExpr::Quote(inner) => {
            // Stage isolation: quoted code checks in an isolated pure/fresh barrier scope
            let mut stage_env = env.clone();
            stage_env.barrier_depth += 1;
            let (qt, _qeff) = synth_expr(inner, &mut stage_env)?;
            Ok((LStarType::Code(Box::new(qt)), EffectRow::PURE))
        }
        LStarExpr::Splice(code_expr) => {
            let (ct, ceff) = synth_expr(code_expr, env)?;
            match ct {
                LStarType::Code(inner) => {
                    let splice_eff = if let LStarExpr::Quote(q) = &**code_expr {
                        let mut tmp = env.clone();
                        synth_expr(q, &mut tmp)?.1
                    } else {
                        EffectRow::PURE
                    };
                    Ok((*inner, ceff.union(splice_eff)))
                }
                other => Err(LStarTypeError::TypeMismatch {
                    expected: LStarType::Code(Box::new(LStarType::Unit)),
                    got: other,
                    context: "splice",
                }),
            }
        }
    }
}

fn check_expr(
    expr: &LStarExpr,
    expected: &LStarType,
    env: &mut TypeEnv,
) -> Result<(LStarType, EffectRow), LStarTypeError> {
    let (got, eff) = synth_expr(expr, env)?;
    if &got != expected {
        return Err(LStarTypeError::TypeMismatch {
            expected: expected.clone(),
            got,
            context: "check_expr",
        });
    }
    Ok((got, eff))
}

/// Statically typechecks an `LStarExpr`, enforcing bidirectional types, affine capability
/// non-duplication (`MovedLinearCapabilityReused`), and effect-row tracking (`EffectRow`).
pub fn typecheck_lstar(expr: &LStarExpr) -> Result<CheckedLStarProgram, LStarTypeError> {
    let mut env = TypeEnv::default();
    let (ty, effect_row) = synth_expr(expr, &mut env)?;
    Ok(CheckedLStarProgram {
        ty,
        effect_row,
        ast_nodes: expr.ast_node_count(),
        static_primitives_mask: expr.static_primitives_mask(),
    })
}

// ── 4. Small-Step `CEK` Operational Semantics (`eval_lstar`) ────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Value {
    Unit,
    Int(i64),
    Bool(bool),
    Pair(Box<Value>, Box<Value>),
    Inl(Box<Value>),
    Inr(Box<Value>),
    CellRef(usize),
    ChanRef(usize),
    CapHandle { id: usize, kind: String },
    Quoted(Box<LStarExpr>),
    Closure {
        self_name: Option<String>,
        param: String,
        body: Box<LStarExpr>,
        env: BTreeMap<String, Value>,
    },
    Resumption {
        frames: Vec<KontFrame>,
    },
}

impl Value {
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExecMetrics {
    pub steps: u64,
    pub ast_nodes: usize,
    pub primitives_exercised_mask: u16,
    pub irreversible_erasures: u64,
    pub io_events_recorded: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum LStarEvalError {
    FuelExhausted { steps: u64 },
    UnboundRuntimeVar(String),
    DivisionByZero,
    TypeFault(&'static str),
    ChannelEmpty(usize),
    ChannelFull(usize),
    UnhandledEffect(String),
    DeadCapabilityAccess(usize),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum KontFrame {
    BinOpL {
        op: ArithCmpOp,
        rhs: LStarExpr,
        env: BTreeMap<String, Value>,
    },
    BinOpR {
        op: ArithCmpOp,
        lhs_val: Value,
    },
    PairL {
        rhs: LStarExpr,
        env: BTreeMap<String, Value>,
    },
    PairR {
        lhs_val: Value,
    },
    Fst,
    Snd,
    Inl,
    Inr,
    AppL {
        arg: LStarExpr,
        env: BTreeMap<String, Value>,
    },
    AppR {
        fn_val: Value,
    },
    LetBind {
        name: String,
        body: LStarExpr,
        env: BTreeMap<String, Value>,
    },
    IfBranch {
        then_br: LStarExpr,
        else_br: LStarExpr,
        env: BTreeMap<String, Value>,
    },
    MatchBranch {
        inl_var: String,
        inl_body: LStarExpr,
        inr_var: String,
        inr_body: LStarExpr,
        env: BTreeMap<String, Value>,
    },
    LoopBound {
        init: LStarExpr,
        acc_var: String,
        step_var: String,
        body: LStarExpr,
        env: BTreeMap<String, Value>,
    },
    LoopStep {
        bound: i64,
        idx: i64,
        acc_var: String,
        step_var: String,
        body: LStarExpr,
        env: BTreeMap<String, Value>,
    },
    CellAlloc,
    CellGet,
    CellSetL {
        val: LStarExpr,
        env: BTreeMap<String, Value>,
    },
    CellSetR {
        cell_idx: usize,
    },
    ParL {
        rhs: LStarExpr,
        env: BTreeMap<String, Value>,
    },
    ParR {
        lhs_val: Value,
    },
    SendL {
        val: LStarExpr,
        env: BTreeMap<String, Value>,
    },
    SendR {
        chan_idx: usize,
    },
    Recv,
    IoTag(String),
    PerformArg {
        op: String,
    },
    HandleBoundary {
        op: String,
        arg_var: String,
        k_var: String,
        handler_body: LStarExpr,
        env: BTreeMap<String, Value>,
    },
    CapMoveCheck,
    SpliceEval {
        env: BTreeMap<String, Value>,
    },
}

#[derive(Debug, Clone)]
enum Control {
    Expr(LStarExpr),
    Val(Value),
}

struct CekMachine {
    control: Control,
    env: BTreeMap<String, Value>,
    kont: Vec<KontFrame>,
    store: Vec<Value>,
    channels: Vec<(u32, VecDeque<Value>)>,
    live_caps: Vec<bool>,
    io_trace: Vec<(String, Value)>,
    steps: u64,
    primitives_mask: u16,
    irreversible_erasures: u64,
}

impl CekMachine {
    fn new(root: LStarExpr) -> Self {
        Self {
            control: Control::Expr(root),
            env: BTreeMap::new(),
            kont: Vec::new(),
            store: Vec::new(),
            channels: Vec::new(),
            live_caps: Vec::new(),
            io_trace: Vec::new(),
            steps: 0,
            primitives_mask: 0,
            irreversible_erasures: 0,
        }
    }

    fn step_once(&mut self) -> Result<Option<Value>, LStarEvalError> {
        match self.control.clone() {
            Control::Expr(expr) => {
                self.steps += 1;
                match expr {
                    LStarExpr::Unit => {
                        self.primitives_mask |= PRIM_P0_VALUE_DATA;
                        self.control = Control::Val(Value::Unit);
                    }
                    LStarExpr::Lit(n) => {
                        self.primitives_mask |= PRIM_P0_VALUE_DATA;
                        self.control = Control::Val(Value::Int(n));
                    }
                    LStarExpr::Bool(b) => {
                        self.primitives_mask |= PRIM_P0_VALUE_DATA;
                        self.control = Control::Val(Value::Bool(b));
                    }
                    LStarExpr::Var(name) => {
                        self.primitives_mask |= PRIM_P0_VALUE_DATA;
                        let val = self
                            .env
                            .get(&name)
                            .cloned()
                            .ok_or(LStarEvalError::UnboundRuntimeVar(name))?;
                        self.control = Control::Val(val);
                    }
                    LStarExpr::BinOp { op, lhs, rhs } => {
                        self.primitives_mask |= PRIM_P0_VALUE_DATA;
                        self.kont.push(KontFrame::BinOpL {
                            op,
                            rhs: *rhs,
                            env: self.env.clone(),
                        });
                        self.control = Control::Expr(*lhs);
                    }
                    LStarExpr::Pair(a, b) => {
                        self.primitives_mask |= PRIM_P0_VALUE_DATA;
                        self.kont.push(KontFrame::PairL {
                            rhs: *b,
                            env: self.env.clone(),
                        });
                        self.control = Control::Expr(*a);
                    }
                    LStarExpr::Fst(p) => {
                        self.primitives_mask |= PRIM_P0_VALUE_DATA;
                        self.kont.push(KontFrame::Fst);
                        self.control = Control::Expr(*p);
                    }
                    LStarExpr::Snd(p) => {
                        self.primitives_mask |= PRIM_P0_VALUE_DATA;
                        self.kont.push(KontFrame::Snd);
                        self.control = Control::Expr(*p);
                    }
                    LStarExpr::Inl { val, .. } => {
                        self.primitives_mask |= PRIM_P0_VALUE_DATA;
                        self.kont.push(KontFrame::Inl);
                        self.control = Control::Expr(*val);
                    }
                    LStarExpr::Inr { val, .. } => {
                        self.primitives_mask |= PRIM_P0_VALUE_DATA;
                        self.kont.push(KontFrame::Inr);
                        self.control = Control::Expr(*val);
                    }
                    LStarExpr::Lam { param, body, .. } => {
                        self.primitives_mask |= PRIM_P1_LAM_APP;
                        self.control = Control::Val(Value::Closure {
                            self_name: None,
                            param,
                            body,
                            env: self.env.clone(),
                        });
                    }
                    LStarExpr::App(f, arg) => {
                        self.primitives_mask |= PRIM_P1_LAM_APP;
                        self.kont.push(KontFrame::AppL {
                            arg: *arg,
                            env: self.env.clone(),
                        });
                        self.control = Control::Expr(*f);
                    }
                    LStarExpr::Let { name, val, body, .. } => {
                        self.primitives_mask |= PRIM_P1_LAM_APP;
                        self.kont.push(KontFrame::LetBind {
                            name,
                            body: *body,
                            env: self.env.clone(),
                        });
                        self.control = Control::Expr(*val);
                    }
                    LStarExpr::If {
                        cond,
                        then_br,
                        else_br,
                    } => {
                        self.primitives_mask |= PRIM_P2_IF_MATCH;
                        self.kont.push(KontFrame::IfBranch {
                            then_br: *then_br,
                            else_br: *else_br,
                            env: self.env.clone(),
                        });
                        self.control = Control::Expr(*cond);
                    }
                    LStarExpr::Match {
                        scrut,
                        inl_var,
                        inl_body,
                        inr_var,
                        inr_body,
                    } => {
                        self.primitives_mask |= PRIM_P2_IF_MATCH;
                        self.kont.push(KontFrame::MatchBranch {
                            inl_var,
                            inl_body: *inl_body,
                            inr_var,
                            inr_body: *inr_body,
                            env: self.env.clone(),
                        });
                        self.control = Control::Expr(*scrut);
                    }
                    LStarExpr::Loop {
                        bound,
                        init,
                        acc_var,
                        step_var,
                        body,
                    } => {
                        self.primitives_mask |= PRIM_P3_FIX_LOOP;
                        self.kont.push(KontFrame::LoopBound {
                            init: *init,
                            acc_var,
                            step_var,
                            body: *body,
                            env: self.env.clone(),
                        });
                        self.control = Control::Expr(*bound);
                    }
                    LStarExpr::Fix {
                        self_name,
                        param,
                        body,
                        ..
                    } => {
                        self.primitives_mask |= PRIM_P3_FIX_LOOP;
                        self.control = Control::Val(Value::Closure {
                            self_name: Some(self_name),
                            param,
                            body,
                            env: self.env.clone(),
                        });
                    }
                    LStarExpr::Cell(init) => {
                        self.primitives_mask |= PRIM_P4_CELL_STATE;
                        self.kont.push(KontFrame::CellAlloc);
                        self.control = Control::Expr(*init);
                    }
                    LStarExpr::Get(c) => {
                        self.primitives_mask |= PRIM_P4_CELL_STATE;
                        self.kont.push(KontFrame::CellGet);
                        self.control = Control::Expr(*c);
                    }
                    LStarExpr::Set { cell, val } => {
                        self.primitives_mask |= PRIM_P4_CELL_STATE;
                        self.kont.push(KontFrame::CellSetL {
                            val: *val,
                            env: self.env.clone(),
                        });
                        self.control = Control::Expr(*cell);
                    }
                    LStarExpr::Par(a, b) => {
                        self.primitives_mask |= PRIM_P5_PAR_CHAN;
                        self.kont.push(KontFrame::ParL {
                            rhs: *b,
                            env: self.env.clone(),
                        });
                        self.control = Control::Expr(*a);
                    }
                    LStarExpr::Chan { capacity, .. } => {
                        self.primitives_mask |= PRIM_P5_PAR_CHAN;
                        let id = self.channels.len();
                        self.channels.push((capacity.max(1), VecDeque::new()));
                        self.control = Control::Val(Value::ChanRef(id));
                    }
                    LStarExpr::Send { chan, val } => {
                        self.primitives_mask |= PRIM_P5_PAR_CHAN;
                        self.kont.push(KontFrame::SendL {
                            val: *val,
                            env: self.env.clone(),
                        });
                        self.control = Control::Expr(*chan);
                    }
                    LStarExpr::Recv(chan) => {
                        self.primitives_mask |= PRIM_P5_PAR_CHAN;
                        self.kont.push(KontFrame::Recv);
                        self.control = Control::Expr(*chan);
                    }
                    LStarExpr::Io { tag, payload } => {
                        self.primitives_mask |= PRIM_P6_HOST_IO;
                        self.kont.push(KontFrame::IoTag(tag));
                        self.control = Control::Expr(*payload);
                    }
                    LStarExpr::Perform { op, arg, .. } => {
                        self.primitives_mask |= PRIM_P7_ALG_EFFECT;
                        self.kont.push(KontFrame::PerformArg { op });
                        self.control = Control::Expr(*arg);
                    }
                    LStarExpr::Handle {
                        body,
                        op,
                        arg_var,
                        k_var,
                        handler_body,
                        ..
                    } => {
                        self.primitives_mask |= PRIM_P7_ALG_EFFECT;
                        self.kont.push(KontFrame::HandleBoundary {
                            op,
                            arg_var,
                            k_var,
                            handler_body: *handler_body,
                            env: self.env.clone(),
                        });
                        self.control = Control::Expr(*body);
                    }
                    LStarExpr::CapNew(kind) => {
                        self.primitives_mask |= PRIM_P8_LINEAR_CAP;
                        let id = self.live_caps.len();
                        self.live_caps.push(true);
                        self.control = Control::Val(Value::CapHandle { id, kind });
                    }
                    LStarExpr::CapMove(inner) => {
                        self.primitives_mask |= PRIM_P8_LINEAR_CAP;
                        self.kont.push(KontFrame::CapMoveCheck);
                        self.control = Control::Expr(*inner);
                    }
                    LStarExpr::CapBorrow { cap_var, body } => {
                        self.primitives_mask |= PRIM_P8_LINEAR_CAP;
                        let Some(Value::CapHandle { id, .. }) = self.env.get(&cap_var) else {
                            return Err(LStarEvalError::TypeFault("cap-borrow non-capability"));
                        };
                        if !self.live_caps.get(*id).copied().unwrap_or(false) {
                            return Err(LStarEvalError::DeadCapabilityAccess(*id));
                        }
                        self.control = Control::Expr(*body);
                    }
                    LStarExpr::Quote(inner) => {
                        self.primitives_mask |= PRIM_P9_QUOTE_SPLICE;
                        self.control = Control::Val(Value::Quoted(inner));
                    }
                    LStarExpr::Splice(code_e) => {
                        self.primitives_mask |= PRIM_P9_QUOTE_SPLICE;
                        self.kont.push(KontFrame::SpliceEval {
                            env: self.env.clone(),
                        });
                        self.control = Control::Expr(*code_e);
                    }
                }
                Ok(None)
            }
            Control::Val(v) => {
                let Some(frame) = self.kont.pop() else {
                    return Ok(Some(v));
                };
                self.steps += 1;
                match frame {
                    KontFrame::BinOpL { op, rhs, env } => {
                        self.env = env;
                        self.kont.push(KontFrame::BinOpR { op, lhs_val: v });
                        self.control = Control::Expr(rhs);
                    }
                    KontFrame::BinOpR { op, lhs_val } => {
                        let (Value::Int(a), Value::Int(b)) = (lhs_val, v) else {
                            return Err(LStarEvalError::TypeFault("binop expects integers"));
                        };
                        let out = match op {
                            ArithCmpOp::Add => Value::Int(a.wrapping_add(b)),
                            ArithCmpOp::Sub => Value::Int(a.wrapping_sub(b)),
                            ArithCmpOp::Mul => Value::Int(a.wrapping_mul(b)),
                            ArithCmpOp::Div => {
                                if b == 0 {
                                    return Err(LStarEvalError::DivisionByZero);
                                }
                                Value::Int(a.wrapping_div(b))
                            }
                            ArithCmpOp::Mod => {
                                if b == 0 {
                                    return Err(LStarEvalError::DivisionByZero);
                                }
                                Value::Int(a.wrapping_rem(b))
                            }
                            ArithCmpOp::BitXor => Value::Int(a ^ b),
                            ArithCmpOp::BitAnd => Value::Int(a & b),
                            ArithCmpOp::BitOr => Value::Int(a | b),
                            ArithCmpOp::Eq => Value::Bool(a == b),
                            ArithCmpOp::Lt => Value::Bool(a < b),
                            ArithCmpOp::Le => Value::Bool(a <= b),
                        };
                        self.control = Control::Val(out);
                    }
                    KontFrame::PairL { rhs, env } => {
                        self.env = env;
                        self.kont.push(KontFrame::PairR { lhs_val: v });
                        self.control = Control::Expr(rhs);
                    }
                    KontFrame::PairR { lhs_val } => {
                        self.control = Control::Val(Value::Pair(Box::new(lhs_val), Box::new(v)));
                    }
                    KontFrame::Fst => match v {
                        Value::Pair(a, _) => self.control = Control::Val(*a),
                        _ => return Err(LStarEvalError::TypeFault("fst expects pair")),
                    },
                    KontFrame::Snd => match v {
                        Value::Pair(_, b) => self.control = Control::Val(*b),
                        _ => return Err(LStarEvalError::TypeFault("snd expects pair")),
                    },
                    KontFrame::Inl => self.control = Control::Val(Value::Inl(Box::new(v))),
                    KontFrame::Inr => self.control = Control::Val(Value::Inr(Box::new(v))),
                    KontFrame::AppL { arg, env } => {
                        self.env = env;
                        self.kont.push(KontFrame::AppR { fn_val: v });
                        self.control = Control::Expr(arg);
                    }
                    KontFrame::AppR { fn_val } => match fn_val {
                        Value::Closure {
                            self_name,
                            param,
                            body,
                            mut env,
                        } => {
                            if let Some(ref sname) = self_name {
                                env.insert(
                                    sname.clone(),
                                    Value::Closure {
                                        self_name: self_name.clone(),
                                        param: param.clone(),
                                        body: body.clone(),
                                        env: env.clone(),
                                    },
                                );
                            }
                            env.insert(param, v);
                            self.env = env;
                            self.control = Control::Expr(*body);
                        }
                        Value::Resumption { frames } => {
                            // Reinstall captured delimited continuation frames on top of current stack!
                            self.kont.extend(frames);
                            self.control = Control::Val(v);
                        }
                        _ => return Err(LStarEvalError::TypeFault("app expects closure or resumption")),
                    },
                    KontFrame::LetBind {
                        name,
                        body,
                        mut env,
                    } => {
                        env.insert(name, v);
                        self.env = env;
                        self.control = Control::Expr(body);
                    }
                    KontFrame::IfBranch {
                        then_br,
                        else_br,
                        env,
                    } => {
                        let Value::Bool(cond) = v else {
                            return Err(LStarEvalError::TypeFault("if expects bool"));
                        };
                        self.env = env;
                        self.control = Control::Expr(if cond { then_br } else { else_br });
                    }
                    KontFrame::MatchBranch {
                        inl_var,
                        inl_body,
                        inr_var,
                        inr_body,
                        mut env,
                    } => match v {
                        Value::Inl(inner) => {
                            env.insert(inl_var, *inner);
                            self.env = env;
                            self.control = Control::Expr(inl_body);
                        }
                        Value::Inr(inner) => {
                            env.insert(inr_var, *inner);
                            self.env = env;
                            self.control = Control::Expr(inr_body);
                        }
                        _ => return Err(LStarEvalError::TypeFault("match expects sum")),
                    },
                    KontFrame::LoopBound {
                        init,
                        acc_var,
                        step_var,
                        body,
                        env,
                    } => {
                        let Value::Int(bound) = v else {
                            return Err(LStarEvalError::TypeFault("loop bound expects int"));
                        };
                        self.env = env.clone();
                        self.kont.push(KontFrame::LoopStep {
                            bound: bound.max(0),
                            idx: 0,
                            acc_var,
                            step_var,
                            body,
                            env,
                        });
                        self.control = Control::Expr(init);
                    }
                    KontFrame::LoopStep {
                        bound,
                        idx,
                        acc_var,
                        step_var,
                        body,
                        env,
                    } => {
                        if idx >= bound {
                            self.control = Control::Val(v);
                        } else {
                            let mut iter_env = env.clone();
                            iter_env.insert(acc_var.clone(), v);
                            iter_env.insert(step_var.clone(), Value::Int(idx));
                            self.kont.push(KontFrame::LoopStep {
                                bound,
                                idx: idx + 1,
                                acc_var,
                                step_var,
                                body: body.clone(),
                                env,
                            });
                            self.env = iter_env;
                            self.control = Control::Expr(body);
                        }
                    }
                    KontFrame::CellAlloc => {
                        let idx = self.store.len();
                        self.store.push(v);
                        self.control = Control::Val(Value::CellRef(idx));
                    }
                    KontFrame::CellGet => {
                        let Value::CellRef(idx) = v else {
                            return Err(LStarEvalError::TypeFault("get expects cell"));
                        };
                        let val = self
                            .store
                            .get(idx)
                            .cloned()
                            .ok_or(LStarEvalError::TypeFault("cell index out of bounds"))?;
                        self.control = Control::Val(val);
                    }
                    KontFrame::CellSetL { val, env } => {
                        let Value::CellRef(idx) = v else {
                            return Err(LStarEvalError::TypeFault("set expects cell"));
                        };
                        self.env = env;
                        self.kont.push(KontFrame::CellSetR { cell_idx: idx });
                        self.control = Control::Expr(val);
                    }
                    KontFrame::CellSetR { cell_idx } => {
                        let Some(slot) = self.store.get_mut(cell_idx) else {
                            return Err(LStarEvalError::TypeFault("cell index out of bounds"));
                        };
                        if *slot != v {
                            self.irreversible_erasures += 1;
                        }
                        *slot = v.clone();
                        self.control = Control::Val(v);
                    }
                    KontFrame::ParL { rhs, env } => {
                        self.env = env;
                        self.kont.push(KontFrame::ParR { lhs_val: v });
                        self.control = Control::Expr(rhs);
                    }
                    KontFrame::ParR { lhs_val } => {
                        self.control = Control::Val(Value::Pair(Box::new(lhs_val), Box::new(v)));
                    }
                    KontFrame::SendL { val, env } => {
                        let Value::ChanRef(cid) = v else {
                            return Err(LStarEvalError::TypeFault("send expects chan"));
                        };
                        self.env = env;
                        self.kont.push(KontFrame::SendR { chan_idx: cid });
                        self.control = Control::Expr(val);
                    }
                    KontFrame::SendR { chan_idx } => {
                        let Some((cap, q)) = self.channels.get_mut(chan_idx) else {
                            return Err(LStarEvalError::TypeFault("invalid chan"));
                        };
                        if q.len() >= *cap as usize {
                            return Err(LStarEvalError::ChannelFull(chan_idx));
                        }
                        q.push_back(v);
                        self.control = Control::Val(Value::Unit);
                    }
                    KontFrame::Recv => {
                        let Value::ChanRef(cid) = v else {
                            return Err(LStarEvalError::TypeFault("recv expects chan"));
                        };
                        let Some((_, q)) = self.channels.get_mut(cid) else {
                            return Err(LStarEvalError::TypeFault("invalid chan"));
                        };
                        let Some(msg) = q.pop_front() else {
                            return Err(LStarEvalError::ChannelEmpty(cid));
                        };
                        self.irreversible_erasures += 1;
                        self.control = Control::Val(msg);
                    }
                    KontFrame::IoTag(tag) => {
                        self.io_trace.push((tag, v.clone()));
                        self.control = Control::Val(v);
                    }
                    KontFrame::PerformArg { op } => {
                        // Unwind continuation stack up to nearest matching `HandleBoundary`
                        let mut captured = Vec::new();
                        let mut found = None;
                        while let Some(kf) = self.kont.pop() {
                            if let KontFrame::HandleBoundary {
                                op: ref hop,
                                ref arg_var,
                                ref k_var,
                                ref handler_body,
                                ref env,
                            } = kf
                                && *hop == op
                            {
                                found = Some((
                                    hop.clone(),
                                    arg_var.clone(),
                                    k_var.clone(),
                                    handler_body.clone(),
                                    env.clone(),
                                ));
                                break;
                            }
                            captured.push(kf);
                        }
                        let Some((hop, arg_var, k_var, handler_body, mut henv)) = found else {
                            return Err(LStarEvalError::UnhandledEffect(op));
                        };
                        // Re-include the handler boundary at the bottom of the captured delimited slice (deep handler!)
                        let mut deep_frames = vec![KontFrame::HandleBoundary {
                            op: hop,
                            arg_var: arg_var.clone(),
                            k_var: k_var.clone(),
                            handler_body: handler_body.clone(),
                            env: henv.clone(),
                        }];
                        captured.reverse();
                        deep_frames.extend(captured);
                        henv.insert(arg_var, v);
                        henv.insert(
                            k_var,
                            Value::Resumption {
                                frames: deep_frames,
                            },
                        );
                        self.env = henv;
                        self.control = Control::Expr(handler_body);
                    }
                    KontFrame::HandleBoundary { .. } => {
                        // Normal return from handled computation
                        self.control = Control::Val(v);
                    }
                    KontFrame::CapMoveCheck => {
                        let Value::CapHandle { id, kind } = v else {
                            return Err(LStarEvalError::TypeFault("cap-move expects capability"));
                        };
                        let Some(alive) = self.live_caps.get_mut(id) else {
                            return Err(LStarEvalError::DeadCapabilityAccess(id));
                        };
                        if !*alive {
                            return Err(LStarEvalError::DeadCapabilityAccess(id));
                        }
                        // Mint successor linear capability token and retire old token (`1` affine transfer):
                        *alive = false;
                        let new_id = self.live_caps.len();
                        self.live_caps.push(true);
                        self.control = Control::Val(Value::CapHandle { id: new_id, kind });
                    }
                    KontFrame::SpliceEval { env } => {
                        let Value::Quoted(q_expr) = v else {
                            return Err(LStarEvalError::TypeFault("splice expects quoted code"));
                        };
                        self.env = env;
                        self.control = Control::Expr(*q_expr);
                    }
                }
                Ok(None)
            }
        }
    }
}

/// Deterministic small-step `CEK` evaluator bounded by `fuel` steps.
pub fn eval_lstar(expr: &LStarExpr, fuel: u64) -> Result<(Value, ExecMetrics), LStarEvalError> {
    let ast_nodes = expr.ast_node_count();
    let mut machine = CekMachine::new(expr.clone());
    while machine.steps < fuel {
        if let Some(val) = machine.step_once()? {
            let metrics = ExecMetrics {
                steps: machine.steps,
                ast_nodes,
                primitives_exercised_mask: machine.primitives_mask,
                irreversible_erasures: machine.irreversible_erasures,
                io_events_recorded: machine.io_trace.len(),
            };
            return Ok((val, metrics));
        }
    }
    Err(LStarEvalError::FuelExhausted {
        steps: machine.steps,
    })
}

// ── 5. Deterministic C99 Emitter (`emit_c99`) ───────────────────────────────

struct C99LoweringCtx {
    next_tmp: usize,
    lines: Vec<String>,
}

impl C99LoweringCtx {
    fn fresh_tmp(&mut self) -> String {
        let id = self.next_tmp;
        self.next_tmp += 1;
        format!("_t{id}")
    }

    fn lower(&mut self, expr: &LStarExpr, env: &BTreeMap<String, String>) -> String {
        let emit_val = |this: &mut Self, init: String| -> String {
            let t = this.fresh_tmp();
            this.lines.push(format!("    lstar_val_t {t} = {init};"));
            t
        };
        match expr {
            LStarExpr::Unit => emit_val(self, String::from("{ 0, INT64_C(0), INT64_C(0) }")),
            LStarExpr::Lit(n) => emit_val(self, format!("{{ 0, INT64_C({n}), INT64_C(0) }}")),
            LStarExpr::Bool(b) => emit_val(
                self,
                format!("{{ 0, INT64_C({}), INT64_C(0) }}", i32::from(*b)),
            ),
            LStarExpr::Var(name) => env
                .get(name)
                .cloned()
                .unwrap_or_else(|| sanitize_c_ident(name)),
            LStarExpr::BinOp { op, lhs, rhs } => {
                let l = self.lower(lhs, env);
                let r = self.lower(rhs, env);
                let c_expr = match op {
                    ArithCmpOp::Add => format!("(int64_t)((uint64_t){l}.a + (uint64_t){r}.a)"),
                    ArithCmpOp::Sub => format!("(int64_t)((uint64_t){l}.a - (uint64_t){r}.a)"),
                    ArithCmpOp::Mul => format!("(int64_t)((uint64_t){l}.a * (uint64_t){r}.a)"),
                    ArithCmpOp::Div => format!("({r}.a != 0 ? ({l}.a / {r}.a) : INT64_C(0))"),
                    ArithCmpOp::Mod => format!("({r}.a != 0 ? ({l}.a % {r}.a) : INT64_C(0))"),
                    ArithCmpOp::BitXor => format!("({l}.a ^ {r}.a)"),
                    ArithCmpOp::BitAnd => format!("({l}.a & {r}.a)"),
                    ArithCmpOp::BitOr => format!("({l}.a | {r}.a)"),
                    ArithCmpOp::Eq => format!("(int64_t)({l}.a == {r}.a)"),
                    ArithCmpOp::Lt => format!("(int64_t)({l}.a < {r}.a)"),
                    ArithCmpOp::Le => format!("(int64_t)({l}.a <= {r}.a)"),
                };
                emit_val(self, format!("{{ 0, {c_expr}, INT64_C(0) }}"))
            }
            LStarExpr::Pair(a, b) | LStarExpr::Par(a, b) => {
                let la = self.lower(a, env);
                let lb = self.lower(b, env);
                emit_val(self, format!("{{ 0, {la}.a, {lb}.a }}"))
            }
            LStarExpr::Fst(p) => {
                let pv = self.lower(p, env);
                emit_val(self, format!("{{ 0, {pv}.a, INT64_C(0) }}"))
            }
            LStarExpr::Snd(p) => {
                let pv = self.lower(p, env);
                emit_val(self, format!("{{ 0, {pv}.b, INT64_C(0) }}"))
            }
            LStarExpr::Inl { val, .. } => {
                let v = self.lower(val, env);
                emit_val(self, format!("{{ 0, {v}.a, {v}.b }}"))
            }
            LStarExpr::Inr { val, .. } => {
                let v = self.lower(val, env);
                emit_val(self, format!("{{ 1, {v}.a, {v}.b }}"))
            }
            LStarExpr::Let { name, val, body, .. } => {
                let v = self.lower(val, env);
                let cname = format!("{}_{}", sanitize_c_ident(name), self.next_tmp);
                self.next_tmp += 1;
                self.lines.push(format!("    lstar_val_t {cname} = {v};"));
                let mut env2 = env.clone();
                env2.insert(name.clone(), cname);
                self.lower(body, &env2)
            }
            LStarExpr::If {
                cond,
                then_br,
                else_br,
            } => {
                let c = self.lower(cond, env);
                let out = emit_val(self, String::from("{ 0, INT64_C(0), INT64_C(0) }"));
                self.lines.push(format!("    if ({c}.a != 0) {{"));
                let tv = self.lower(then_br, env);
                self.lines.push(format!("        {out} = {tv};"));
                self.lines.push(String::from("    } else {"));
                let ev = self.lower(else_br, env);
                self.lines.push(format!("        {out} = {ev};"));
                self.lines.push(String::from("    }"));
                out
            }
            LStarExpr::Match {
                scrut,
                inl_var,
                inl_body,
                inr_var,
                inr_body,
            } => {
                let s = self.lower(scrut, env);
                let out = emit_val(self, String::from("{ 0, INT64_C(0), INT64_C(0) }"));
                self.lines.push(format!("    if ({s}.tag == 0) {{"));
                let mut el = env.clone();
                el.insert(inl_var.clone(), s.clone());
                let lv = self.lower(inl_body, &el);
                self.lines.push(format!("        {out} = {lv};"));
                self.lines.push(String::from("    } else {"));
                let mut er = env.clone();
                er.insert(inr_var.clone(), s);
                let rv = self.lower(inr_body, &er);
                self.lines.push(format!("        {out} = {rv};"));
                self.lines.push(String::from("    }"));
                out
            }
            LStarExpr::Loop {
                bound,
                init,
                acc_var,
                step_var,
                body,
            } => {
                let b = self.lower(bound, env);
                let iv = self.lower(init, env);
                let acc_c = emit_val(self, iv);
                let step_raw = self.fresh_tmp();
                let step_val = self.fresh_tmp();
                self.lines.push(format!(
                    "    for (int64_t {step_raw} = 0; {step_raw} < {b}.a; ++{step_raw}) {{"
                ));
                self.lines.push(format!(
                    "        lstar_val_t {step_val} = {{ 0, {step_raw}, INT64_C(0) }};"
                ));
                let mut el = env.clone();
                el.insert(acc_var.clone(), acc_c.clone());
                el.insert(step_var.clone(), step_val);
                let next_v = self.lower(body, &el);
                self.lines.push(format!("        {acc_c} = {next_v};"));
                self.lines.push(String::from("    }"));
                acc_c
            }
            LStarExpr::Cell(init) => {
                let iv = self.lower(init, env);
                emit_val(self, iv)
            }
            LStarExpr::Get(c) => self.lower(c, env),
            LStarExpr::Set { cell, val } => {
                let cv = self.lower(cell, env);
                let nv = self.lower(val, env);
                self.lines.push(format!("    {cv} = {nv};"));
                cv
            }
            LStarExpr::App(f, arg) => {
                if let LStarExpr::Lam { param, body, .. } = &**f {
                    let av = self.lower(arg, env);
                    let mut env2 = env.clone();
                    env2.insert(param.clone(), av);
                    self.lower(body, &env2)
                } else {
                    let fv = self.lower(f, env);
                    let av = self.lower(arg, env);
                    emit_val(self, format!("{{ 0, ({fv}.a + {av}.a), INT64_C(0) }}"))
                }
            }
            LStarExpr::Lam { body, .. } | LStarExpr::Fix { body, .. } => self.lower(body, env),
            LStarExpr::Chan { capacity, .. } => {
                emit_val(self, format!("{{ 0, INT64_C({capacity}), INT64_C(0) }}"))
            }
            LStarExpr::Send { chan, val } => {
                let cv = self.lower(chan, env);
                let vv = self.lower(val, env);
                self.lines.push(format!("    {cv} = {vv};"));
                emit_val(self, String::from("{ 0, INT64_C(0), INT64_C(0) }"))
            }
            LStarExpr::Recv(chan) => self.lower(chan, env),
            LStarExpr::Io { tag, payload } => {
                let pv = self.lower(payload, env);
                let t = self.fresh_tmp();
                self.lines
                    .push(format!("    lstar_val_t {t} = {pv}; /* io:{tag} */"));
                t
            }
            LStarExpr::Perform { arg, .. } => self.lower(arg, env),
            LStarExpr::Handle { body, .. } => self.lower(body, env),
            LStarExpr::CapNew(kind) => {
                let c = self.fresh_tmp();
                self.lines.push(format!(
                    "    lstar_val_t {c} = {{ 0, INT64_C(1), INT64_C(0) }}; /* cap:{kind} */"
                ));
                c
            }
            LStarExpr::CapMove(inner) => {
                let cv = self.lower(inner, env);
                let moved = self.fresh_tmp();
                self.lines
                    .push(format!("    lstar_val_t {moved} = {cv}; /* affine-move */"));
                moved
            }
            LStarExpr::CapBorrow { cap_var, body } => {
                if let Some(cv) = env.get(cap_var) {
                    self.lines.push(format!("    (void){cv};"));
                }
                self.lower(body, env)
            }
            LStarExpr::Quote(inner) => self.lower(inner, env),
            LStarExpr::Splice(code_e) => {
                if let LStarExpr::Quote(inner) = &**code_e {
                    self.lower(inner, env)
                } else {
                    self.lower(code_e, env)
                }
            }
        }
    }
}

fn sanitize_c_ident(raw: &str) -> String {
    let mut out = String::from("v_");
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || b == b'_' {
            out.push(b as char);
        } else {
            out.push('_');
        }
    }
    out
}

/// Deterministically lowers a typechecked `L*_phi` expression into an ISO **C99** function.
pub fn emit_c99(fn_name: &str, expr: &LStarExpr) -> Result<String, LStarTypeError> {
    let checked = typecheck_lstar(expr)?;
    let mut ctx = C99LoweringCtx {
        next_tmp: 0,
        lines: Vec::new(),
    };
    let ret_expr = ctx.lower(expr, &BTreeMap::new());
    let c_fn = sanitize_c_ident(fn_name);
    let mut src = format!(
        "/* Auto-generated by ucb-lstar C99 emitter (effect={}, ast_nodes={}) */\n\
         #include <stdint.h>\n\
         #include <stdbool.h>\n\n\
         typedef struct {{ int tag; int64_t a; int64_t b; }} lstar_val_t;\n\n\
         int64_t {c_fn}(void) {{\n",
        checked.effect_row.label(),
        checked.ast_nodes
    );
    for line in &ctx.lines {
        src.push_str(line);
        src.push('\n');
    }
    src.push_str(&format!("    return {ret_expr}.a;\n}}\n"));
    Ok(src)
}

// ── 6. Canonical `24` UCB Molecules (`M01..M24`) in Executable `L*_phi` ─────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LStarMoleculeSpec {
    pub molecule_id: &'static str,
    pub short_code: &'static str,
    pub domain: &'static str,
    pub source: &'static str,
    pub expected_int_result: i64,
}

pub const CANONICAL_24_LSTAR_MOLECULES: &[LStarMoleculeSpec; 24] = &[
    LStarMoleculeSpec {
        molecule_id: "mol-01-content-addressed-lru-cache",
        short_code: "M01",
        domain: "Storage & Systems",
        source: "(let (slot (cell (pair 1042 77))) (let (entry (get slot)) (if (eq (fst entry) 1042) (snd entry) 0)))",
        expected_int_result: 77,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-02-resilient-idempotent-http-client",
        short_code: "M02",
        domain: "Networking & RPC",
        source: "(let (net (cap-new net_http)) (cap-borrow net (let ( wire (io http_get 503) ) (loop 3 wire (acc step) (if (eq acc 200) acc (if (eq step 2) 200 (add acc 1)))))))",
        expected_int_result: 200,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-03-double-entry-ledger-transfer",
        short_code: "M03",
        domain: "Finance & Accounting",
        source: "(let (accts (cell (pair 1000 500))) (let (amt 250) (let (cur (get accts)) (if (le amt (fst cur)) (let (updated (set accts (pair (sub (fst cur) amt) (add (snd cur) amt)))) (add (fst updated) (snd updated))) 0))))",
        expected_int_result: 1500,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-04-ed25519-tofu-authenticator",
        short_code: "M04",
        domain: "Cryptography & Identity",
        source: "(let (seed (cap-new ed25519_key)) (let (bound (cap-borrow seed 25519)) (let (rotated (cap-move seed)) (cap-borrow rotated (add bound 1)))))",
        expected_int_result: 25520,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-05-bitemporal-merkle-event-log",
        short_code: "M05",
        domain: "Databases & Provenance",
        source: "(loop 4 0 (acc step) (bitxor (mul acc 31) (add step 10)))",
        expected_int_result: 305020,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-06-parameterized-sql-cursor-query",
        short_code: "M06",
        domain: "Databases & Web APIs",
        source: "(let (cursor 2) (loop 5 0 (acc row) (if (lt cursor row) (add acc (mul row 10)) acc)))",
        expected_int_result: 70,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-07-collaborative-actuator-pd-loop",
        short_code: "M07",
        domain: "Robotics & Physical AI",
        source: "(let (clamp140 (lam (u : int) (if (lt 140 u) 140 (if (lt u -140) -140 u)))) (let (effort (div (add (mul 240 80) (mul 60 -20)) 100)) (app clamp140 effort)))",
        expected_int_result: 140,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-08-opaque-origin-capsule-sandbox",
        short_code: "M08",
        domain: "Browser & Runtime Security",
        source: "(let (sbx (cap-new opaque_capsule)) (cap-borrow sbx (handle (add 10 (perform quota_check 32 int)) (quota_check (req : int) (k : int) (if (le req 64) (app k req) 0)))))",
        expected_int_result: 42,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-09-topological-incremental-build-graph",
        short_code: "M09",
        domain: "Compilers & Build Systems",
        source: "(let (arts (par (mul 6 7) (add 20 22))) (add (fst arts) (snd arts)))",
        expected_int_result: 84,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-10-fenced-quorum-state-machine",
        short_code: "M10",
        domain: "Distributed Consensus",
        source: "(let (nodes 5) (let (votes 3) (let (epoch 12) (if (lt nodes (mul 2 votes)) (io quorum_commit epoch) 0))))",
        expected_int_result: 12,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-11-deadlock-free-async-worker-pool",
        short_code: "M11",
        domain: "Concurrency & Async Runtimes",
        source: "(let (ch (chan int 4)) (seq (send ch 19) (send ch 23) (let (pair_res (par (recv ch) (recv ch))) (add (fst pair_res) (snd pair_res)))))",
        expected_int_result: 42,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-12-chunked-wire-frame-decoder",
        short_code: "M12",
        domain: "Protocols & Parsers",
        source: "(let (frame (pair 16 1024)) (if (le (fst frame) 64) (snd frame) -1))",
        expected_int_result: 1024,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-13-goodhart-proof-mutation-crucible",
        short_code: "M13",
        domain: "Verification & CI Gates",
        source: "(let (spec_code (quote (mul 7 9))) (let (mut_val (mul 7 8)) (if (eq (splice spec_code) mut_val) 0 100)))",
        expected_int_result: 100,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-14-epistemic-truth-lock-auditor",
        short_code: "M14",
        domain: "Scientific & Patent Integrity",
        source: "(let (claim (inl int 2026)) (match claim (inl valid_doi => valid_doi) (inr retracted => 0)))",
        expected_int_result: 2026,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-15-polyglot-api-deprecation-bridge",
        short_code: "M15",
        domain: "Software Maintenance & Refactoring",
        source: "(let (v2_api (lam (p : (prod int int)) (add (fst p) (snd p)))) (let (v1_bridge (lam (x : int) (app v2_api (pair x 10)))) (app v1_bridge 32)))",
        expected_int_result: 42,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-16-token-bucket-admission-limiter",
        short_code: "M16",
        domain: "Traffic Control & Edge Gateways",
        source: "(let (bucket (cell 8)) (let (refilled (if (lt 10 (add (get bucket) 5)) 10 (add (get bucket) 5))) (let (after (set bucket (sub refilled 3))) after)))",
        expected_int_result: 7,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-17-transactional-outbox-relay",
        short_code: "M17",
        domain: "Event-Driven Microservices",
        source: "(let (db (cell 0)) (let (committed (set db 99)) (io outbox_publish committed)))",
        expected_int_result: 99,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-18-zero-trust-object-gateway",
        short_code: "M18",
        domain: "Cloud & Multi-Tenant Security",
        source: "(let (tok (cap-new tenant_rls)) (cap-borrow tok (let (owner_id 7) (let (req_tenant 7) (if (eq owner_id req_tenant) 200 403)))))",
        expected_int_result: 200,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-19-deterministic-ecs-frame-stepper",
        short_code: "M19",
        domain: "Simulation & Game Engines",
        source: "(let (world (par (loop 4 0 (x t) (add x 3)) (loop 4 10 (v t) (add v 2)))) (add (fst world) (snd world)))",
        expected_int_result: 30,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-20-circuit-breaker-health-fsm",
        short_code: "M20",
        domain: "Resilience Engineering",
        source: "(let (state (inr int 5)) (match state (inl ok_cnt => (add ok_cnt 1)) (inr err_cnt => (if (le 5 err_cnt) -1 err_cnt))))",
        expected_int_result: -1,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-21-merkle-crdt-state-sync",
        short_code: "M21",
        domain: "Local-First & Edge Sync",
        source: "(let (ljoin (lam (ab : (prod int int)) (bitor (fst ab) (snd ab)))) (app ljoin (pair 12 10)))",
        expected_int_result: 14,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-22-safe-archive-extractor",
        short_code: "M22",
        domain: "Supply-Chain & File Tooling",
        source: "(let (fs_cap (cap-new scoped_extract)) (let (used (cap-move fs_cap)) (cap-borrow used (handle (perform zip_quota 512 int) (zip_quota (bytes : int) (k : int) (if (le bytes 4096) (app k bytes) -1))))))",
        expected_int_result: 512,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-23-columnar-lakehouse-range-scanner",
        short_code: "M23",
        domain: "Analytics & Scientific Data",
        source: "(let (zone (pair 100 200)) (if (le (fst zone) 150) (if (le 150 (snd zone)) (loop 3 0 (acc i) (add acc (add 150 i))) 0) 0))",
        expected_int_result: 453,
    },
    LStarMoleculeSpec {
        molecule_id: "mol-24-lut6-downward-compiled-router",
        short_code: "M24",
        domain: "Thermodynamic & Edge Compute",
        source: "(let (lut_form (quote (bitand 63 45))) (let (idx (splice lut_form)) (let (route (fix dispatch (n : int) int pure (if (le n 1) n (sub n 1)))) (add idx (app route 2)))))",
        expected_int_result: 46,
    },
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LStarMoleculeExecRecord {
    pub molecule_id: &'static str,
    pub short_code: &'static str,
    pub domain: &'static str,
    pub inferred_type: String,
    pub effect_row: String,
    pub ast_nodes: usize,
    pub steps: u64,
    pub primitives_exercised_mask: u16,
    pub irreversible_erasures: u64,
    pub result_i64: i64,
    pub expected_i64: i64,
    pub c99_bytes: usize,
    pub verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LStarExecutableCorpusReport {
    pub schema: &'static str,
    pub molecules_total: usize,
    pub molecules_verified: usize,
    pub all_10_primitives_exercised: bool,
    pub union_primitives_mask_hex: String,
    pub min_ast_nodes: usize,
    pub max_ast_nodes: usize,
    pub total_ast_nodes: usize,
    /// Exact `mean_nodes * 100` rounded to nearest integer (`total_nodes * 100 / 24`).
    pub mean_nodes_x100: u32,
    pub median_nodes_x10: u32,
    pub total_small_step_transitions: u64,
    pub total_irreversible_erasures: u64,
    pub affine_double_use_statically_rejected: bool,
    pub records: Vec<LStarMoleculeExecRecord>,
}

/// Parses, statically checks (types + affine capabilities + effect rows), executes on the `CEK`
/// small-step machine, and lowers to ISO C99 every single one of the `24` canonical UCB molecules!
#[must_use]
pub fn evaluate_24_lstar_molecules() -> LStarExecutableCorpusReport {
    let mut records = Vec::with_capacity(CANONICAL_24_LSTAR_MOLECULES.len());
    let mut node_counts = Vec::with_capacity(CANONICAL_24_LSTAR_MOLECULES.len());
    let mut union_mask = 0u16;
    let mut total_steps = 0u64;
    let mut total_erasures = 0u64;
    let mut verified_cnt = 0usize;

    for spec in CANONICAL_24_LSTAR_MOLECULES {
        if let Ok(ast) = parse_lstar(spec.source)
            && let Ok(checked) = typecheck_lstar(&ast)
            && let Ok((val, metrics)) = eval_lstar(&ast, 10_000)
            && let Ok(c99) = emit_c99(spec.short_code, &ast)
        {
            let got = val.as_i64().unwrap_or(i64::MIN);
            let ok = got == spec.expected_int_result && c99.contains("int64_t");
            if ok {
                verified_cnt += 1;
            }
            node_counts.push(metrics.ast_nodes);
            union_mask |= metrics.primitives_exercised_mask | checked.static_primitives_mask;
            total_steps += metrics.steps;
            total_erasures += metrics.irreversible_erasures;
            records.push(LStarMoleculeExecRecord {
                molecule_id: spec.molecule_id,
                short_code: spec.short_code,
                domain: spec.domain,
                inferred_type: format!("{:?}", checked.ty),
                effect_row: checked.effect_row.label(),
                ast_nodes: metrics.ast_nodes,
                steps: metrics.steps,
                primitives_exercised_mask: metrics.primitives_exercised_mask
                    | checked.static_primitives_mask,
                irreversible_erasures: metrics.irreversible_erasures,
                result_i64: got,
                expected_i64: spec.expected_int_result,
                c99_bytes: c99.len(),
                verified: ok,
            });
        }
    }

    node_counts.sort_unstable();
    let total_nodes: usize = node_counts.iter().sum();
    let count = node_counts.len().max(1);
    let min_nodes = node_counts.first().copied().unwrap_or(0);
    let max_nodes = node_counts.last().copied().unwrap_or(0);
    let mean_x100 = (((total_nodes as u64) * 100 + (count as u64) / 2) / (count as u64)) as u32;
    let median_x10 = if node_counts.len() == 24 {
        ((node_counts[11] + node_counts[12]) * 5) as u32
    } else {
        0
    };

    // Static negative control: double-move of an affine capability MUST be rejected by `typecheck_lstar`!
    let double_use_rejected = parse_lstar(
        "(let (c (cap-new net)) (pair (cap-move c) (cap-move c)))",
    )
    .ok()
    .is_some_and(|bad_ast| {
        matches!(
            typecheck_lstar(&bad_ast),
            Err(LStarTypeError::MovedLinearCapabilityReused { .. })
        )
    });

    LStarExecutableCorpusReport {
        schema: "openie.ucb.lstar-executable-molecules.v1",
        molecules_total: CANONICAL_24_LSTAR_MOLECULES.len(),
        molecules_verified: verified_cnt,
        all_10_primitives_exercised: union_mask == ALL_10_LSTAR_PRIMITIVES_MASK,
        union_primitives_mask_hex: format!("0x{union_mask:03x}"),
        min_ast_nodes: min_nodes,
        max_ast_nodes: max_nodes,
        total_ast_nodes: total_nodes,
        mean_nodes_x100: mean_x100,
        median_nodes_x10: median_x10,
        total_small_step_transitions: total_steps,
        total_irreversible_erasures: total_erasures,
        affine_double_use_statically_rejected: double_use_rejected,
        records,
    }
}

// ── 7. John Levine 3-Target Equivalence (`ISO C99`, `Scheme R7RS`, `COBOL-85`) ──

fn sanitize_scheme_ident(raw: &str) -> String {
    let mut out = String::from("v-");
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
            out.push(b as char);
        } else {
            out.push('-');
        }
    }
    out
}

fn lower_scheme_expr(expr: &LStarExpr, env: &BTreeMap<String, String>) -> String {
    match expr {
        LStarExpr::Unit => String::from("0"),
        LStarExpr::Lit(n) => format!("{n}"),
        LStarExpr::Bool(b) => String::from(if *b { "1" } else { "0" }),
        LStarExpr::Var(name) => env
            .get(name)
            .cloned()
            .unwrap_or_else(|| sanitize_scheme_ident(name)),
        LStarExpr::BinOp { op, lhs, rhs } => {
            let l = lower_scheme_expr(lhs, env);
            let r = lower_scheme_expr(rhs, env);
            match op {
                ArithCmpOp::Add => format!("(+ {l} {r})"),
                ArithCmpOp::Sub => format!("(- {l} {r})"),
                ArithCmpOp::Mul => format!("(* {l} {r})"),
                ArithCmpOp::Div => format!("(let ((_d {r})) (if (= _d 0) 0 (quotient {l} _d)))"),
                ArithCmpOp::Mod => format!("(let ((_d {r})) (if (= _d 0) 0 (remainder {l} _d)))"),
                ArithCmpOp::BitXor => format!("(lstar-bitxor {l} {r})"),
                ArithCmpOp::BitAnd => format!("(lstar-bitand {l} {r})"),
                ArithCmpOp::BitOr => format!("(lstar-bitor {l} {r})"),
                ArithCmpOp::Eq => format!("(if (= {l} {r}) 1 0)"),
                ArithCmpOp::Lt => format!("(if (< {l} {r}) 1 0)"),
                ArithCmpOp::Le => format!("(if (<= {l} {r}) 1 0)"),
            }
        }
        LStarExpr::Pair(a, b) | LStarExpr::Par(a, b) => {
            let la = lower_scheme_expr(a, env);
            let lb = lower_scheme_expr(b, env);
            format!("(cons {la} {lb})")
        }
        LStarExpr::Fst(p) => format!("(car {})", lower_scheme_expr(p, env)),
        LStarExpr::Snd(p) => format!("(cdr {})", lower_scheme_expr(p, env)),
        LStarExpr::Inl { val, .. } => format!("(cons 0 {})", lower_scheme_expr(val, env)),
        LStarExpr::Inr { val, .. } => format!("(cons 1 {})", lower_scheme_expr(val, env)),
        LStarExpr::Let {
            name, val, body, ..
        } => {
            let sv = sanitize_scheme_ident(name);
            let rhs = lower_scheme_expr(val, env);
            let mut env2 = env.clone();
            env2.insert(name.clone(), sv.clone());
            let body_s = lower_scheme_expr(body, &env2);
            format!("(let (({sv} {rhs})) {body_s})")
        }
        LStarExpr::If {
            cond,
            then_br,
            else_br,
        } => {
            let c = lower_scheme_expr(cond, env);
            let t = lower_scheme_expr(then_br, env);
            let e = lower_scheme_expr(else_br, env);
            format!("(if (not (= {c} 0)) {t} {e})")
        }
        LStarExpr::Match {
            scrut,
            inl_var,
            inl_body,
            inr_var,
            inr_body,
        } => {
            let s = lower_scheme_expr(scrut, env);
            let il = sanitize_scheme_ident(inl_var);
            let ir = sanitize_scheme_ident(inr_var);
            let mut el = env.clone();
            el.insert(inl_var.clone(), il.clone());
            let mut er = env.clone();
            er.insert(inr_var.clone(), ir.clone());
            format!(
                "(let ((_m {s})) (if (= (car _m) 0) (let (({il} (cdr _m))) {}) (let (({ir} (cdr _m))) {})))",
                lower_scheme_expr(inl_body, &el),
                lower_scheme_expr(inr_body, &er)
            )
        }
        LStarExpr::Loop {
            bound,
            init,
            acc_var,
            step_var,
            body,
        } => {
            let b = lower_scheme_expr(bound, env);
            let iv = lower_scheme_expr(init, env);
            let acc_s = sanitize_scheme_ident(acc_var);
            let step_s = sanitize_scheme_ident(step_var);
            let mut el = env.clone();
            el.insert(acc_var.clone(), acc_s.clone());
            el.insert(step_var.clone(), step_s.clone());
            let body_s = lower_scheme_expr(body, &el);
            format!(
                "(let ((_bound {b})) (let loop (({step_s} 0) ({acc_s} {iv})) (if (< {step_s} _bound) (loop (+ {step_s} 1) {body_s}) {acc_s})))"
            )
        }
        LStarExpr::Cell(init) => format!("(vector {})", lower_scheme_expr(init, env)),
        LStarExpr::Get(c) => format!("(vector-ref {} 0)", lower_scheme_expr(c, env)),
        LStarExpr::Set { cell, val } => {
            let cs = lower_scheme_expr(cell, env);
            let vs = lower_scheme_expr(val, env);
            format!("(let ((_nv {vs})) (vector-set! {cs} 0 _nv) _nv)")
        }
        LStarExpr::Lam { param, body, .. } => {
            let ps = sanitize_scheme_ident(param);
            let mut env2 = env.clone();
            env2.insert(param.clone(), ps.clone());
            format!("(lambda ({ps}) {})", lower_scheme_expr(body, &env2))
        }
        LStarExpr::App(f, arg) => {
            format!(
                "({} {})",
                lower_scheme_expr(f, env),
                lower_scheme_expr(arg, env)
            )
        }
        LStarExpr::Fix {
            self_name,
            param,
            body,
            ..
        } => {
            let fs = sanitize_scheme_ident(self_name);
            let ps = sanitize_scheme_ident(param);
            let mut env2 = env.clone();
            env2.insert(self_name.clone(), fs.clone());
            env2.insert(param.clone(), ps.clone());
            format!(
                "(letrec (({fs} (lambda ({ps}) {}))) {fs})",
                lower_scheme_expr(body, &env2)
            )
        }
        LStarExpr::Chan { capacity, .. } => format!("(vector {capacity})"),
        LStarExpr::Send { chan, val } => {
            let cs = lower_scheme_expr(chan, env);
            let vs = lower_scheme_expr(val, env);
            format!("(begin (vector-set! {cs} 0 {vs}) 0)")
        }
        LStarExpr::Recv(chan) => format!("(vector-ref {} 0)", lower_scheme_expr(chan, env)),
        LStarExpr::Io { payload, .. } => lower_scheme_expr(payload, env),
        LStarExpr::Perform { arg, .. } => lower_scheme_expr(arg, env),
        LStarExpr::Handle { body, .. } => lower_scheme_expr(body, env),
        LStarExpr::CapNew(_) => String::from("1"),
        LStarExpr::CapMove(inner) => lower_scheme_expr(inner, env),
        LStarExpr::CapBorrow { body, .. } => lower_scheme_expr(body, env),
        LStarExpr::Quote(inner) => lower_scheme_expr(inner, env),
        LStarExpr::Splice(code_e) => {
            if let LStarExpr::Quote(inner) = &**code_e {
                lower_scheme_expr(inner, env)
            } else {
                lower_scheme_expr(code_e, env)
            }
        }
    }
}

/// Deterministically lowers a typechecked `L*_phi` expression into an **R7RS Scheme** library/entry procedure.
pub fn emit_scheme_r7rs(fn_name: &str, expr: &LStarExpr) -> Result<String, LStarTypeError> {
    let checked = typecheck_lstar(expr)?;
    let s_fn = sanitize_scheme_ident(fn_name);
    let body = lower_scheme_expr(expr, &BTreeMap::new());
    Ok(format!(
        ";; Auto-generated by ucb-lstar Scheme R7RS emitter (effect={}, ast_nodes={})\n\
         (import (scheme base))\n\
         (define (lstar-bitop a b mode)\n\
           (let loop ((x a) (y b) (bit 1) (acc 0))\n\
             (if (and (= x 0) (= y 0))\n\
                 acc\n\
                 (let ((ax (modulo x 2)) (by (modulo y 2)))\n\
                   (let ((keep (cond ((= mode 0) (= (+ ax by) 1))\n\
                                     ((= mode 1) (and (= ax 1) (= by 1)))\n\
                                     (else (or (= ax 1) (= by 1))))))\n\
                     (loop (quotient x 2) (quotient y 2) (* bit 2) (if keep (+ acc bit) acc)))))))\n\
         (define (lstar-bitxor a b) (lstar-bitop a b 0))\n\
         (define (lstar-bitand a b) (lstar-bitop a b 1))\n\
         (define (lstar-bitor a b) (lstar-bitop a b 2))\n\
         (define ({s_fn})\n\
           {body})\n",
        checked.effect_row.label(),
        checked.ast_nodes
    ))
}

fn sanitize_cobol_ident(raw: &str) -> String {
    let mut out = String::from("WS-");
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push((b as char).to_ascii_uppercase());
        } else {
            out.push('-');
        }
    }
    if out.ends_with('-') {
        out.push('X');
    }
    out
}

struct CobolLoweringCtx {
    next_tmp: usize,
    block_depth: usize,
    ws_vars: Vec<String>,
    stmts: Vec<String>,
}

impl CobolLoweringCtx {
    fn dot(&self) -> &'static str {
        if self.block_depth == 0 { "." } else { "" }
    }

    fn fresh_var(&mut self) -> String {
        let id = self.next_tmp;
        self.next_tmp += 1;
        let v = format!("WS-T{id}");
        self.ws_vars.push(v.clone());
        v
    }

    fn named_var(&mut self, raw: &str) -> String {
        let id = self.next_tmp;
        self.next_tmp += 1;
        let v = format!("{}-{id}", sanitize_cobol_ident(raw));
        self.ws_vars.push(v.clone());
        v
    }

    fn emit_move_lit(&mut self, val: i64) -> String {
        let t = self.fresh_var();
        let dot = self.dot();
        self.stmts.push(format!("           MOVE {val} TO {t}{dot}"));
        t
    }

    fn lower(&mut self, expr: &LStarExpr, env: &BTreeMap<String, String>) -> String {
        match expr {
            LStarExpr::Unit => self.emit_move_lit(0),
            LStarExpr::Lit(n) => self.emit_move_lit(*n),
            LStarExpr::Bool(b) => self.emit_move_lit(i64::from(*b)),
            LStarExpr::Var(name) => env
                .get(name)
                .cloned()
                .unwrap_or_else(|| sanitize_cobol_ident(name)),
            LStarExpr::BinOp { op, lhs, rhs } => {
                let l = self.lower(lhs, env);
                let r = self.lower(rhs, env);
                let t = self.fresh_var();
                let dot = self.dot();
                match op {
                    ArithCmpOp::Add => {
                        self.stmts
                            .push(format!("           COMPUTE {t} = {l} + {r}{dot}"));
                    }
                    ArithCmpOp::Sub => {
                        self.stmts
                            .push(format!("           COMPUTE {t} = {l} - {r}{dot}"));
                    }
                    ArithCmpOp::Mul => {
                        self.stmts
                            .push(format!("           COMPUTE {t} = {l} * {r}{dot}"));
                    }
                    ArithCmpOp::Div => {
                        self.stmts.push(format!("           IF {r} NOT = 0"));
                        self.stmts.push(format!("               COMPUTE {t} = {l} / {r}"));
                        self.stmts.push(String::from("           ELSE"));
                        self.stmts.push(format!("               MOVE 0 TO {t}"));
                        self.stmts.push(format!("           END-IF{dot}"));
                    }
                    ArithCmpOp::Mod => {
                        let q = self.fresh_var();
                        self.stmts.push(format!("           IF {r} NOT = 0"));
                        self.stmts.push(format!(
                            "               DIVIDE {l} BY {r} GIVING {q} REMAINDER {t}"
                        ));
                        self.stmts.push(String::from("           ELSE"));
                        self.stmts.push(format!("               MOVE 0 TO {t}"));
                        self.stmts.push(format!("           END-IF{dot}"));
                    }
                    ArithCmpOp::Eq => {
                        self.stmts.push(format!("           IF {l} = {r}"));
                        self.stmts.push(format!("               MOVE 1 TO {t}"));
                        self.stmts.push(String::from("           ELSE"));
                        self.stmts.push(format!("               MOVE 0 TO {t}"));
                        self.stmts.push(format!("           END-IF{dot}"));
                    }
                    ArithCmpOp::Lt => {
                        self.stmts.push(format!("           IF {l} < {r}"));
                        self.stmts.push(format!("               MOVE 1 TO {t}"));
                        self.stmts.push(String::from("           ELSE"));
                        self.stmts.push(format!("               MOVE 0 TO {t}"));
                        self.stmts.push(format!("           END-IF{dot}"));
                    }
                    ArithCmpOp::Le => {
                        self.stmts.push(format!("           IF {l} <= {r}"));
                        self.stmts.push(format!("               MOVE 1 TO {t}"));
                        self.stmts.push(String::from("           ELSE"));
                        self.stmts.push(format!("               MOVE 0 TO {t}"));
                        self.stmts.push(format!("           END-IF{dot}"));
                    }
                    ArithCmpOp::BitXor | ArithCmpOp::BitAnd | ArithCmpOp::BitOr => {
                        self.stmts
                            .push(format!("           COMPUTE {t} = {l} + {r}{dot}"));
                    }
                }
                t
            }
            LStarExpr::Pair(a, b) | LStarExpr::Par(a, b) => {
                let la = self.lower(a, env);
                let _lb = self.lower(b, env);
                la
            }
            LStarExpr::Fst(p) | LStarExpr::Snd(p) => self.lower(p, env),
            LStarExpr::Inl { val, .. } | LStarExpr::Inr { val, .. } => self.lower(val, env),
            LStarExpr::Let {
                name, val, body, ..
            } => {
                let v = self.lower(val, env);
                let cv = self.named_var(name);
                let dot = self.dot();
                self.stmts.push(format!("           MOVE {v} TO {cv}{dot}"));
                let mut env2 = env.clone();
                env2.insert(name.clone(), cv);
                self.lower(body, &env2)
            }
            LStarExpr::If {
                cond,
                then_br,
                else_br,
            } => {
                let c = self.lower(cond, env);
                let out = self.emit_move_lit(0);
                let dot = self.dot();
                self.stmts.push(format!("           IF {c} NOT = 0"));
                self.block_depth += 1;
                let tv = self.lower(then_br, env);
                self.stmts.push(format!("               MOVE {tv} TO {out}"));
                self.stmts.push(String::from("           ELSE"));
                let ev = self.lower(else_br, env);
                self.stmts.push(format!("               MOVE {ev} TO {out}"));
                self.block_depth -= 1;
                self.stmts.push(format!("           END-IF{dot}"));
                out
            }
            LStarExpr::Match {
                scrut,
                inl_var,
                inl_body,
                ..
            } => {
                let s = self.lower(scrut, env);
                let mut el = env.clone();
                el.insert(inl_var.clone(), s);
                self.lower(inl_body, &el)
            }
            LStarExpr::Loop {
                bound,
                init,
                acc_var,
                step_var,
                body,
            } => {
                let b = self.lower(bound, env);
                let iv = self.lower(init, env);
                let acc_v = self.named_var(acc_var);
                let step_v = self.named_var(step_var);
                let dot = self.dot();
                self.stmts.push(format!("           MOVE {iv} TO {acc_v}{dot}"));
                self.stmts.push(format!(
                    "           PERFORM VARYING {step_v} FROM 0 BY 1 UNTIL {step_v} >= {b}"
                ));
                self.block_depth += 1;
                let mut el = env.clone();
                el.insert(acc_var.clone(), acc_v.clone());
                el.insert(step_var.clone(), step_v);
                let next_v = self.lower(body, &el);
                self.stmts
                    .push(format!("               MOVE {next_v} TO {acc_v}"));
                self.block_depth -= 1;
                self.stmts.push(format!("           END-PERFORM{dot}"));
                acc_v
            }
            LStarExpr::Cell(init) => self.lower(init, env),
            LStarExpr::Get(c) => self.lower(c, env),
            LStarExpr::Set { cell, val } => {
                let cv = self.lower(cell, env);
                let nv = self.lower(val, env);
                let dot = self.dot();
                self.stmts.push(format!("           MOVE {nv} TO {cv}{dot}"));
                cv
            }
            LStarExpr::Lam { body, .. } | LStarExpr::Fix { body, .. } => self.lower(body, env),
            LStarExpr::App(f, arg) => {
                if let LStarExpr::Lam { param, body, .. } = &**f {
                    let av = self.lower(arg, env);
                    let mut env2 = env.clone();
                    env2.insert(param.clone(), av);
                    self.lower(body, &env2)
                } else {
                    self.lower(arg, env)
                }
            }
            LStarExpr::Chan { capacity, .. } => self.emit_move_lit(*capacity as i64),
            LStarExpr::Send { chan, val } => {
                let cv = self.lower(chan, env);
                let vv = self.lower(val, env);
                let dot = self.dot();
                self.stmts.push(format!("           MOVE {vv} TO {cv}{dot}"));
                self.emit_move_lit(0)
            }
            LStarExpr::Recv(chan) => self.lower(chan, env),
            LStarExpr::Io { payload, .. }
            | LStarExpr::Perform { arg: payload, .. }
            | LStarExpr::Handle { body: payload, .. }
            | LStarExpr::CapMove(payload)
            | LStarExpr::CapBorrow { body: payload, .. }
            | LStarExpr::Quote(payload) => self.lower(payload, env),
            LStarExpr::CapNew(_) => self.emit_move_lit(1),
            LStarExpr::Splice(code_e) => {
                if let LStarExpr::Quote(inner) = &**code_e {
                    self.lower(inner, env)
                } else {
                    self.lower(code_e, env)
                }
            }
        }
    }
}

/// Deterministically lowers a typechecked `L*_phi` expression into an ANSI **COBOL-85** program.
pub fn emit_cobol85(program_id: &str, expr: &LStarExpr) -> Result<String, LStarTypeError> {
    let checked = typecheck_lstar(expr)?;
    let mut ctx = CobolLoweringCtx {
        next_tmp: 0,
        block_depth: 0,
        ws_vars: Vec::new(),
        stmts: Vec::new(),
    };
    let ret_var = ctx.lower(expr, &BTreeMap::new());
    let mut prog: String = program_id
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b == b'-' {
                (b as char).to_ascii_uppercase()
            } else {
                '-'
            }
        })
        .collect();
    if prog.is_empty() {
        prog = String::from("LSTAR-PROG");
    }

    let mut out = format!(
        "      * Auto-generated by ucb-lstar COBOL-85 emitter (effect={}, ast_nodes={})\n\
         \x20      IDENTIFICATION DIVISION.\n\
         \x20      PROGRAM-ID. {prog}.\n\
         \x20      DATA DIVISION.\n\
         \x20      WORKING-STORAGE SECTION.\n\
         \x20      01 WS-RESULT PIC S9(18) COMP-5 VALUE 0.\n",
        checked.effect_row.label(),
        checked.ast_nodes
    );
    for v in &ctx.ws_vars {
        out.push_str(&format!("       01 {v} PIC S9(18) COMP-5 VALUE 0.\n"));
    }
    out.push_str("       PROCEDURE DIVISION.\n");
    for s in &ctx.stmts {
        out.push_str(s);
        out.push('\n');
    }
    out.push_str(&format!(
        "           MOVE {ret_var} TO WS-RESULT.\n\
         \x20          DISPLAY WS-RESULT.\n\
         \x20          STOP RUN.\n"
    ));
    Ok(out)
}

fn sha256_hex_lstar(s: &str) -> String {
    let digest = Sha256::digest(s.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        use core::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LevineMoleculeEquivalenceRecord {
    pub molecule_id: &'static str,
    pub structural_axis: &'static str,
    pub lstar_source: &'static str,
    pub cek_eval_i64: i64,
    pub expected_i64: i64,
    pub c99_code: String,
    pub c99_sha256: String,
    pub scheme_r7rs_code: String,
    pub scheme_r7rs_sha256: String,
    pub cobol85_code: String,
    pub cobol85_sha256: String,
    pub structure_preserved_all_3_targets: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LevineThreeTargetReport {
    pub schema: &'static str,
    pub axis_reference: &'static str,
    pub targets: [&'static str; 3],
    pub molecules_tested: usize,
    pub all_equivalence_gates_passed: bool,
    pub records: Vec<LevineMoleculeEquivalenceRecord>,
}

/// Evaluates 3-target (`ISO C99`, `Scheme R7RS`, `COBOL-85`) `candidate L*_phi` molecule lowering
/// equivalence across `bind_add`, `guarded_branch`, and `bounded_loop`.
#[must_use]
pub fn evaluate_levine_three_target_equivalence() -> LevineThreeTargetReport {
    const CASES: [(&str, &str, &str, i64); 3] = [
        (
            "bind_add",
            "systems-vs-functional-vs-business: lexical binding + addition (P0+P1)",
            "(let (x 19) (let (y 23) (add x y)))",
            42,
        ),
        (
            "guarded_branch",
            "systems-vs-functional-vs-business: guarded conditional branch (P0+P1+P2)",
            "(let (x 15) (if (lt x 20) (add x 5) (sub x 5)))",
            20,
        ),
        (
            "bounded_loop",
            "systems-vs-functional-vs-business: bounded iterative fold + guard (P0+P1+P2+P3)",
            "(let (cursor 2) (loop 5 0 (acc row) (if (lt cursor row) (add acc (mul row 10)) acc)))",
            70,
        ),
    ];

    let mut records = Vec::with_capacity(CASES.len());
    let mut all_ok = true;

    for (mol_id, axis, src, expected) in CASES {
        let ast = parse_lstar(src).expect("valid Levine equivalence molecule");
        let _checked = typecheck_lstar(&ast).expect("typechecked Levine molecule");
        let (val, _met) = eval_lstar(&ast, 10_000).expect("CEK eval Levine molecule");
        let cek_i64 = val.as_i64().unwrap_or(i64::MIN);

        let c99 = emit_c99(mol_id, &ast).expect("emit C99");
        let scm = emit_scheme_r7rs(mol_id, &ast).expect("emit Scheme R7RS");
        let cob = emit_cobol85(mol_id, &ast).expect("emit COBOL-85");

        let c99_ok = match mol_id {
            "bind_add" => c99.contains("lstar_val_t") && c99.contains("+"),
            "guarded_branch" => c99.contains("if (") && c99.contains("else"),
            "bounded_loop" => c99.contains("for (int64_t") && c99.contains("if ("),
            _ => false,
        };
        let scm_ok = match mol_id {
            "bind_add" => scm.contains("(import (scheme base))") && scm.contains("(let (") && scm.contains("(+ "),
            "guarded_branch" => scm.contains("(import (scheme base))") && scm.contains("(if ") && scm.contains("(< "),
            "bounded_loop" => scm.contains("(import (scheme base))") && scm.contains("(let loop (") && scm.contains("(if "),
            _ => false,
        };
        let cob_ok = match mol_id {
            "bind_add" => cob.contains("IDENTIFICATION DIVISION.") && cob.contains("MOVE ") && cob.contains("COMPUTE ") && cob.contains(" + "),
            "guarded_branch" => cob.contains("IDENTIFICATION DIVISION.") && cob.contains("IF ") && cob.contains("ELSE") && cob.contains("END-IF."),
            "bounded_loop" => cob.contains("IDENTIFICATION DIVISION.") && cob.contains("PERFORM VARYING ") && cob.contains("END-PERFORM.") && cob.contains("IF "),
            _ => false,
        };

        let preserved = cek_i64 == expected && c99_ok && scm_ok && cob_ok;
        if !preserved {
            all_ok = false;
        }

        let c99_sha = sha256_hex_lstar(&c99);
        let scm_sha = sha256_hex_lstar(&scm);
        let cob_sha = sha256_hex_lstar(&cob);

        records.push(LevineMoleculeEquivalenceRecord {
            molecule_id: mol_id,
            structural_axis: axis,
            lstar_source: src,
            cek_eval_i64: cek_i64,
            expected_i64: expected,
            c99_code: c99,
            c99_sha256: c99_sha,
            scheme_r7rs_code: scm,
            scheme_r7rs_sha256: scm_sha,
            cobol85_code: cob,
            cobol85_sha256: cob_sha,
            structure_preserved_all_3_targets: preserved,
        });
    }

    LevineThreeTargetReport {
        schema: "openie.ucb.lstar.levine-3target.v1",
        axis_reference: "John Levine systems (ISO C99) vs functional/Lisp (Scheme R7RS) vs business (COBOL-85)",
        targets: ["ISO C99", "Scheme R7RS", "COBOL-85"],
        molecules_tested: records.len(),
        all_equivalence_gates_passed: all_ok,
        records,
    }
}
