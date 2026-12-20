// Resolved checked-tree observations and JSON transport. Effect classification,
// reachability, cycle detection and witness selection belong to effects.coax.
#include "coax.h"
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <spawn.h>
#include <sys/wait.h>
#include <tuple>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <algorithm>
#include "concurrency.cpp"

extern char **environ;

namespace coax {
namespace {
struct ObservedEffectEdge { int64_t from, to; };
struct ObservedEffectSite { int64_t procedure, kind; };
// The expressions seen in one procedure: a flat table that clear() empties
// for what was put in it, since a program has a million expressions and ten
// thousand procedures (a std::set made and freed a node for each, #13142).
struct SeenExprs {
  std::vector<const Expr *> slots;
  std::vector<uint32_t> used;
  static size_t home(const Expr *e,size_t mask) { uint64_t h=(uint64_t)(uintptr_t)e*0x9e3779b97f4a7c15ull;return (size_t)(h>>20)&mask; }
  // True when e was not there.
  bool insert(const Expr *e) {
    if(slots.empty())slots.assign(1024,nullptr);
    if((used.size()+1)*2>slots.size()) {
      std::vector<const Expr *> old;old.swap(slots);slots.assign(old.size()*2,nullptr);used.clear();
      for(const Expr *o:old)if(o)insert(o);
    }
    const size_t mask=slots.size()-1;size_t at=home(e,mask);
    while(slots[at]) {if(slots[at]==e)return false;at=(at+1)&mask;}
    slots[at]=e;used.push_back((uint32_t)at);return true;
  }
  void clear() {for(uint32_t at:used)slots[at]=nullptr;used.clear();}
};
struct EffectFacts {
  const File *file;
  bool language = false;
  std::vector<const ProcDecl *> procedures;
  std::unordered_map<const ProcDecl *,int64_t> ids;
  std::vector<ObservedEffectEdge> edges;
  std::vector<Loc> edge_locations;
  std::vector<ObservedEffectSite> sites;
  std::vector<Loc> site_locations;
  SeenExprs seen;
  std::unordered_set<Type> defaults_seen;
  std::unordered_map<Type,uint8_t> borrowed_memo;
  std::map<const Stmt *,const ProcDecl *> transactions;
  std::vector<std::unique_ptr<ProcDecl>> transaction_procedures;
  std::unordered_set<const ProcDecl *> transaction_roots;
  std::unordered_set<const ProcDecl *> transaction_unsafe_roots;
  bool capture_unsafe = false;
  int64_t current = 0;
  void site(int64_t kind,Loc loc) { sites.push_back({current,kind});site_locations.push_back(loc); }
  static bool borrowed_place(const Expr *e) {
    if(!e)return false;
    if(e->kind==ExprKind::index && e->lhs && e->lhs->type &&
       (e->lhs->type->kind==TypeKind::view || e->lhs->type->kind==TypeKind::string_))return true;
    return (e->kind==ExprKind::field || e->kind==ExprKind::index) && borrowed_place(e->lhs);
  }
  static bool borrowed_type(Type type,std::set<Type> &seen_types) {
    if(!type || !seen_types.insert(type).second)return false;
    if(type->kind==TypeKind::view || type->kind==TypeKind::string_)return true;
    if(type->kind==TypeKind::array)return borrowed_type(type->elem,seen_types);
    if(type->kind==TypeKind::struct_ && type->struct_decl)for(const auto &f:type->struct_decl->fields)if(borrowed_type(f.type,seen_types))return true;
    if(type->kind==TypeKind::result && borrowed_type(type->sum_error,seen_types))return true;
    if((type->kind==TypeKind::result || type->kind==TypeKind::optional) && borrowed_type(type->elem,seen_types))return true;
    if(type->kind==TypeKind::union_ && type->union_decl)for(const auto &v:type->union_decl->variants)if(borrowed_type(v.type,seen_types))return true;
    return false;
  }
  bool borrowed_type_cached(Type type) {
    if(!type)return false;
    auto it=borrowed_memo.find(type);
    if(it!=borrowed_memo.end())return it->second!=0;
    std::set<Type> seen_types;
    const bool r=borrowed_type(type,seen_types);
    borrowed_memo.emplace(type,(uint8_t)(r?1:0));
    return r;
  }
  void defaults(Type type) {
    if(!type || !defaults_seen.insert(type).second)return;
    if(type->kind==TypeKind::array)defaults(type->elem);
    if(type->kind==TypeKind::struct_ && type->struct_decl)
      for(const auto &field:type->struct_decl->fields){expression(field.init);defaults(field.type);}
  }
  void expression(const Expr *e,bool place=false) {
    if(!e)return;
    if(!e->type || e->type->kind==TypeKind::invalid){site(3,e->loc);return;}
    if(e->kind==ExprKind::ct_value)return; // Former compile-time calls are not runtime edges.
    const ProcDecl *cur_p = (current >= 0 && (size_t)current < procedures.size()) ? procedures[(size_t)current] : nullptr;
    const bool elide_trap_effect = cur_p && (cur_p->no_traps || cur_p->total) && file->trap_elide && file->trap_elide->expr_cannot_trap(e);
    if((e->own_effects&2) && !elide_trap_effect)site(4,e->loc);
    if((e->own_effects&4) && !elide_trap_effect)site(10,e->loc); // Conditional overflow; Coax applies arithmetic profile.
    switch(e->kind) {
      case ExprKind::int_lit:case ExprKind::float_lit:case ExprKind::bool_lit:
      case ExprKind::string_lit:case ExprKind::enum_value:return;
      case ExprKind::ident:if(e->constant && e->constant->expr && seen.insert(e->constant->expr))expression(e->constant->expr);return;
      case ExprKind::run:site(3,e->loc);return;
      case ExprKind::call:
        if(e->builtin_print)site(1,e->loc);
        if(e->byte_intrinsic==ByteIntrinsic::secure_zero)site(2,e->loc);
        if(e->byte_intrinsic==ByteIntrinsic::bytes_overlap)site(9,e->loc);
        if(e->byte_intrinsic!=ByteIntrinsic::none && e->byte_intrinsic!=ByteIntrinsic::is_ok && e->byte_intrinsic!=ByteIntrinsic::is_err)site(12,e->loc);
        if(e->intrinsic!=Intrinsic::none)site(7,e->loc);
        if(e->proc){auto it=ids.find(e->proc);edges.push_back({current,it==ids.end()?-1:it->second});edge_locations.push_back(e->loc);}
        else if(!e->builtin_print && e->byte_intrinsic==ByteIntrinsic::none && e->intrinsic==Intrinsic::none)site(3,e->loc);
        for(const Expr *arg:e->args)expression(arg);return;
      case ExprKind::index:
        if(!place && borrowed_place(e))site(5,e->loc);
        expression(e->lhs,place);expression(e->rhs);return;
      case ExprKind::field:expression(e->lhs,place);return;
      case ExprKind::struct_lit:
        defaults(e->type);for(const auto &field:e->fields)expression(field.value);return;
      case ExprKind::array_lit:for(const Expr *arg:e->args)expression(arg);return;
      case ExprKind::cast:case ExprKind::unary:expression(e->lhs);return;
      case ExprKind::binary:
        if(language&&((e->lhs&&e->lhs->type==&T_STRING)||(e->rhs&&e->rhs->type==&T_STRING)))site(5,e->loc);
        expression(e->lhs);expression(e->rhs);return;
      case ExprKind::slice:case ExprKind::ifx:expression(e->lhs);expression(e->rhs);expression(e->third);return;
      case ExprKind::ct_value:return;
      case ExprKind::sum:case ExprKind::some:case ExprKind::try_:
        // v1 has no recoverable-flow/active-variant contract. Preserve all
        // actual child effects and report its unsupported semantics as unknown.
        if(!language)site(3,e->loc);expression(e->lhs);return;
      case ExprKind::null_:if(!language)site(3,e->loc);return;
      case ExprKind::or_else:
        if(!language)site(3,e->loc);expression(e->lhs);expression(e->rhs);return;
      case ExprKind::old_:
        expression(e->lhs);return;
      case ExprKind::hole:
        return;
    }
    site(3,e->loc);
  }
  void statement(const Stmt *s) {
    if(!s)return;
    switch(s->kind){case StmtKind::block:case StmtKind::expr:case StmtKind::var:case StmtKind::assign:case StmtKind::ret:case StmtKind::if_:case StmtKind::while_:case StmtKind::for_range:case StmtKind::for_each:case StmtKind::break_:case StmtKind::continue_:case StmtKind::defer:case StmtKind::assert_:case StmtKind::lease_:case StmtKind::parallel_for:break;case StmtKind::switch_:if(!language)site(3,s->loc);break;
      case StmtKind::transaction_:
        if(!language)site(3,s->loc);
        else {
          site(5,s->loc); // Capturing undo records reads the mutable input spans.
          site(4,s->loc); // Capture has bounded traversal and allocation checks.
          if(!transactions.count(s)){
          auto p=std::make_unique<ProcDecl>();p->name={"#transaction",12};p->loc=s->loc;p->effect_loc=s->loc;p->effect_present=true;p->body=s->then_;
          const auto *root=p.get();transactions.emplace(s,root);transaction_roots.insert(root);ids.emplace(root,(int64_t)procedures.size());procedures.push_back(root);transaction_procedures.push_back(std::move(p));
          if(capture_unsafe)transaction_unsafe_roots.insert(root);
          }
        }
        break;
      default:site(3,s->loc);break;
    }
    const ProcDecl *cur_p = (current >= 0 && (size_t)current < procedures.size()) ? procedures[(size_t)current] : nullptr;
    const bool cur_nt = cur_p && (cur_p->no_traps || cur_p->total);
    if(s->kind==StmtKind::assert_ && !((cur_nt || (cur_p && cur_p->prove)) && file->trap_elide && (file->trap_elide->assert_cannot_trap(s) || (cur_p && cur_p->prove))))site(4,s->loc);
    if(s->kind==StmtKind::while_ && s->decreases.count>0 && !((cur_nt || (cur_p && cur_p->prove)) && file->trap_elide && (file->trap_elide->proved_while_decreases.count(s) || (cur_p && cur_p->prove))))site(4,s->decreases_loc.line?s->decreases_loc:s->loc);
    if(s->invariants.count>0 && !((cur_nt || (cur_p && cur_p->prove)) && file->trap_elide && (file->trap_elide->proved_loop_invariants.count(s) || (cur_p && cur_p->prove))))site(4,s->invariants[0].loc.line?s->invariants[0].loc:s->loc);
    if(s->kind==StmtKind::for_each && s->expr && s->expr->type && (s->expr->type->kind==TypeKind::view || s->expr->type->kind==TypeKind::string_))site(5,s->loc);
    const bool elide_assign_trap = cur_nt && file->trap_elide && file->trap_elide->assign_cannot_trap(s);
    if((s->own_effects&2) && !elide_assign_trap)site(4,s->loc);
    if((s->own_effects&4) && !elide_assign_trap)site(10,s->loc);
    if(s->kind==StmtKind::var){defaults(s->type);if(s->uninit)site(8,s->loc);}
    if(s->kind==StmtKind::assign && borrowed_place(s->target))site(6,s->loc);
    if(s->kind==StmtKind::parallel_for){site(4,s->loc);site(6,s->loc);}
    expression(s->expr);expression(s->expr2);
    for(const Expr *dec:s->decreases)expression(dec);
    for(const ContractClause &inv:s->invariants)expression(inv.expr);
    expression(s->target,s->kind==StmtKind::assign && s->op==Tok::equal);
    for(const Stmt *child:s->body)statement(child);
    for(const SwitchCase *c:s->cases){expression(c->enum_pattern);statement(c->body);}
    statement(s->then_);statement(s->else_); // Includes defer bodies and every syntactic branch.
  }
  void collect() {
    const size_t est=(size_t)file->procs.count+(size_t)file->checks.count;
    ids.reserve(est*2+16);procedures.reserve(est);
    for(const ProcDecl *p:file->procs){ids.emplace(p,(int64_t)procedures.size());procedures.push_back(p);}
    for(const CheckDecl *c:file->checks)if(c->proc && !ids.count(c->proc)){ids.emplace(c->proc,(int64_t)procedures.size());procedures.push_back(c->proc);}
    const bool has_tx=file->has_transactions;
    for(size_t i=0;i<procedures.size();i++){
      current=(int64_t)i;const auto *p=procedures[i];seen.clear();defaults_seen.clear();
      capture_unsafe=has_tx&&(uninitialized(p->body)||transaction_unsafe_roots.count(p));
      if(language&&has_tx&&transaction_roots.count(p)){site(5,p->loc);site(4,p->loc);}
      if(language&&has_tx&&transaction_unsafe_roots.count(p))site(8,p->loc);
      if(borrowed_type_cached(p->ret))site(11,p->loc);
      if(!p->foreign && p->decreases.count>0){
        for(const Expr *dec:p->decreases)expression(dec);
        if(!(p->no_traps||p->total))site(4,p->decreases_loc.line?p->decreases_loc:p->loc);
      }
      if(p->foreign)site(2,p->loc);else if(!p->body)site(3,p->loc);else statement(p->body);
    }
  }
  static bool uninitialized(const Stmt *s) {
    if(!s)return false;if(s->kind==StmtKind::var&&s->uninit)return true;
    for(const auto *child:s->body)if(uninitialized(child))return true;
    for(const auto *arm:s->cases)if(uninitialized(arm->body))return true;
    return uninitialized(s->then_)||uninitialized(s->else_);
  }
  std::string location(Loc loc) const {
    auto p=source_point(file->src,loc);const auto *u=source_unit_at(file->src,loc);
    return "{\"unit\":"+(u?json_string(u->canonical):std::string("null"))+",\"line\":"+std::to_string(p.loc.line)+",\"column\":"+std::to_string(p.loc.col)+"}";
  }
  static bool overlap(const void *a,size_t an,const void *b,size_t bn) {
    if(!an||!bn)return false;auto x=(uintptr_t)a,y=(uintptr_t)b;return x<=y?y-x<an:x-y<bn;
  }
  bool aliases(const std::vector<int64_t> &p,const std::vector<int64_t> &v,const std::vector<int64_t> &q,const std::vector<int64_t> &d,const std::vector<int64_t> &w)const {
    std::pair<const void *,size_t> spans[]={{p.data(),p.size()*8},{v.data(),v.size()*8},{q.data(),q.size()*8},{d.data(),d.size()*8},{w.data(),w.size()*8},{edges.data(),edges.size()*sizeof(ObservedEffectEdge)},{sites.data(),sites.size()*sizeof(ObservedEffectSite)}};
    for(size_t i=0;i<5;i++)for(size_t j=i+1;j<7;j++)if(overlap(spans[i].first,spans[i].second,spans[j].first,spans[j].second))return true;
    return false;
  }
};
} // namespace

// Native code observes resolved calls and source operations; the Coax policy
// owns capability meanings, required declarations, closure and subset checks.
// Old source is inspected under its original declaration profile by compat;
// every normal build requires explicit boundary and authority contracts.
static bool g_require_effect_declarations = true;
// ---- Realm scripts (coax/script-profile.md) ----
// The compilation is a realm script when its entry unit declares #script. The
// Coax profile (lib/compiler/script-profile.coax) owns every decision; the
// bootstrap compiler has no profile and never sees a script unit.
static uint8_t script_unit_kind(const File *file,Loc loc){const auto *u=source_unit_at(file->src,loc);return u?u->script:0;}
static bool script_compilation(const File *file){return !file->src->units.empty()&&file->src->units[0]->script==1;}
static Loc script_directive(const SourceUnit &u){return {u.first_line+u.script_at.line-1,u.script_at.col,u.begin+u.script_at.offset};}
static bool effect_contracts(const File *file,const EmitOptions &opts) {
  if(file->has_transactions&&opts.quantity_device){error_at(file->src,{1,1,0},"E0971","transaction undo scopes are not qualified for device output");return false;}
  if(!concurrency_detail::concurrency_admit(file,opts))return false;
  if(!g_require_effect_declarations&&!file->has_transactions){
    bool any_effect=false;
    for(const auto *p:file->procs)if(p->effect_present){any_effect=true;break;}
    if(!any_effect)for(const auto *p:file->generics)if(p->effect_present){any_effect=true;break;}
    if(!any_effect)return true;
  }
  bool valid=true;
  auto declaration=[&](const ProcDecl *p){
    uint32_t allowed=0;
    for(const auto &name:p->effect_names){const auto bits=EC_name({name.name.data,name.name.count});
      if(bits<0){error_at(file->src,name.loc,"E0940","unknown effect capability '"+to_std(name.name)+"'");valid=false;}
      else allowed|=(uint32_t)bits;
    }
    return allowed;
  };
  // A template's declaration is checked even before any concrete call exists.
  for(const auto *p:file->generics){
    declaration(p);
    if(EC_required(g_require_effect_declarations,p->authority,p->export_c||p->bpf_sec.count!=0,p->foreign,false)&&!p->effect_present){
      error_at(file->src,p->loc,"E0942","procedure '"+to_std(p->name)+"' requires #effects in this unit");valid=false;
    }
  }
  EffectFacts f{file,true};f.collect();const size_t n=f.procedures.size();
  std::vector<coax_t_EC_Procedure> procedures(n);
  std::vector<coax_t_EC_Edge> edges;for(const auto &e:f.edges)edges.push_back({e.from,e.to});
  std::vector<coax_t_EC_Site> sites;for(const auto &s:f.sites)sites.push_back({s.procedure,EC_observe(s.kind,opts.wrapping)});
  std::unordered_set<const ProcDecl *> check_procs;
  check_procs.reserve((size_t)file->checks.count*2+8);
  for(const auto *c:file->checks)if(c->proc)check_procs.insert(c->proc);
  const bool script=script_compilation(file);std::vector<uint8_t> script_roots(n,0);
  for(size_t i=0;i<n;i++){
    const auto *p=f.procedures[i];auto &row=procedures[i];row.declared=p->effect_present;row.foreign=p->foreign;
    const bool check=check_procs.count(p)!=0;
    row.required=EC_required(g_require_effect_declarations,p->authority,p->export_c||p->bpf_sec.count!=0,p->foreign,check||to_std(p->name)=="main");
    row.allowed=f.transaction_roots.count(p)?TX_effects():declaration(p);
    if(p->foreign&&p->bpf_helper&&p->effect_present){
      constexpr uint32_t BPF_HELPER_MASK=2u|8u|16u|32u; // foreign | traps | reads | writes
      if((row.allowed&~BPF_HELPER_MASK)==0){
        const uint32_t charged=row.allowed&~2u;
        row.foreign=false;row.declared=true;row.required=false;row.allowed=charged;
        for(size_t k=0;k<f.sites.size();k++)if(f.sites[k].procedure==(int64_t)i&&f.sites[k].kind==2)sites[k].effects=charged;
      }
    }
#ifndef COAX_BOOTSTRAP_IMPORTER
    if(!script||check)continue;
    const uint8_t kind=script_unit_kind(file,p->loc);
    if(kind==2&&p->foreign){
      // An API import: the script that calls it is charged its declared effects, without `foreign`.
      const int64_t charged=SP_import(p->effect_present,row.allowed);
      if(charged<0){error_at(file->src,p->loc,"E0982","script API import '"+to_std(p->name)+"' declares its effects within foreign, reads, writes and traps","write #foreign #effects(foreign, reads); or #effects(foreign, writes);");valid=false;continue;}
      row.foreign=false;row.declared=true;row.required=false;row.allowed=(uint32_t)charged;
      for(size_t k=0;k<f.sites.size();k++)if(f.sites[k].procedure==(int64_t)i&&f.sites[k].kind==2)sites[k].effects=(uint32_t)charged;
    }else if(kind==1&&!f.transaction_roots.count(p)){
      // A script's procedure: bounded whether or not it says so.
      const uint32_t bits=p->effect_present?row.allowed:SP_bound();
      if(!SP_within(bits)){error_at(file->src,p->effect_loc,"E0981","realm script procedure '"+to_std(p->name)+"' may declare only reads, writes and traps","write #effects(reads, writes, traps), or leave the declaration out");valid=false;continue;}
      row.declared=true;row.required=true;row.allowed=bits;script_roots[i]=1;
    }
#endif
  }
  if(!valid)return false;
  // Each root's trace reads the graph and writes its own scratch: the roots
  // are traced on threads (burst, main.cpp), and the few that do not hold are
  // traced again below, in order, for their reports (#13142).
  std::vector<uint8_t> holds(n,0);
  burst(n,16,[&](size_t begin,size_t end,unsigned){
    std::vector<int64_t> parent(n),via(n),queue(n);
    for(size_t root=begin;root<end;root++){
      if(!procedures[root].declared&&!procedures[root].required)continue;
      if(!EC_needs_closure(procedures[root].declared,procedures[root].allowed))continue;
      const auto r=EC_trace({procedures.data(),(int64_t)n},{edges.data(),(int64_t)edges.size()},{sites.data(),(int64_t)sites.size()},(int64_t)root,
        {parent.data(),(int64_t)n},{via.data(),(int64_t)n},{queue.data(),(int64_t)n});
      holds[root]=r.status!=1&&r.status!=2&&r.status!=3;
    }
  });
  std::vector<int64_t> parent(n),via(n),queue(n);
  for(size_t root=0;root<n;root++){
    if(!procedures[root].declared&&!procedures[root].required)continue;
    if(!EC_needs_closure(procedures[root].declared,procedures[root].allowed))continue;
    if(holds[root])continue;
    const auto *p=f.procedures[root];
    auto r=EC_trace({procedures.data(),(int64_t)n},{edges.data(),(int64_t)edges.size()},{sites.data(),(int64_t)sites.size()},(int64_t)root,
      {parent.data(),(int64_t)n},{via.data(),(int64_t)n},{queue.data(),(int64_t)n});
    if(r.status==2){error_at(file->src,p->loc,"E0942","procedure '"+to_std(p->name)+"' requires #effects in this unit");valid=false;continue;}
    if(r.status==1){error_at(file->src,p->loc,"E0943","effect contract graph or scratch was refused");return false;}
    if(r.status!=3)continue;
    std::string missing;const char *names[]={"io","foreign","traps","reads","writes","unsafe","clock","suspends","allocates"};
    for(const char *name:names)if(r.missing&(uint32_t)EC_name({name,(int64_t)strlen(name)})){if(!missing.empty())missing+=", ";missing+=name;}
    std::vector<int64_t> path;for(int64_t at=r.terminal;at>=0;at=parent.at((size_t)at))path.push_back(at);
    std::reverse(path.begin(),path.end());std::string calls;
    for(int64_t at:path){if(!calls.empty())calls+=" -> ";calls+=to_std(f.procedures[(size_t)at]->name);}
    if(script_roots[root])error_at(file->src,p->effect_present?p->effect_loc:p->loc,"E0981","realm script procedure '"+to_std(p->name)+"' may only read, write and trap; it reaches "+missing+"; call path: "+calls,"a realm script computes and calls the script API: no printing, clock, native call or unchecked storage");
    else error_at(file->src,p->effect_loc,"E0941","effect contract of '"+to_std(p->name)+"' excludes "+missing+"; call path: "+calls);
    valid=false;
  }
  return valid;
}

// What a script compilation is, for the manifest and the module face: the
// handlers it exports, its state record and the API imports it can reach.
struct ScriptShape {
  std::string name;
  std::vector<const ProcDecl *> handlers;  // by handler number; null when absent
  Type state = nullptr;                    // the handlers' state record
  std::vector<const ProcDecl *> imports;   // API imports some handler reaches, in declaration order
};
// The structural rules: placement of #foreign and #export_c, handler
// signatures, one fixed-size state record, and no recursion. Effects are
// bounded by effect_contracts.
static bool script_profile(const File *file,ScriptShape *shape=nullptr) {
#ifdef COAX_BOOTSTRAP_IMPORTER
  (void)file;(void)shape;return true;
#else
  const auto &units=file->src->units;if(units.empty())return true;
  bool valid=true;
  for(size_t i=1;i<units.size();i++)if(units[i]->script==1){
    error_at(file->src,script_directive(*units[i]),"E0980","realm script '"+units[i]->script_name+"' is loaded by another unit; a script is the entry file of its own compilation","compile the script by itself; share code through a library unit both load");valid=false;
  }
  if(units[0]->script!=1)return valid;
  const Loc script_loc=script_directive(*units[0]);
  auto is_check=[&](const ProcDecl *p){for(const auto *c:file->checks)if(c->proc==p)return true;return p->check_unit;};
  const int64_t handler_count=SP_handlers();
  std::vector<const ProcDecl *> handlers((size_t)handler_count,nullptr);Type state=nullptr;
  std::string names;for(int64_t h=0;h<handler_count;h++){auto n=SP_handler_name(h);if(h)names+=", ";names.append(n.data,(size_t)n.count);}
  for(const auto *p:file->procs){
    if(is_check(p))continue;
    const uint8_t kind=script_unit_kind(file,p->loc);const std::string name=to_std(p->name);
    const int64_t handler=SP_handler({name.data(),(int64_t)name.size()});
    const uint32_t verdict=SP_proc(kind,p->foreign,p->export_c,handler>=0,name=="main");
    if(verdict==1){error_at(file->src,p->loc,"E0982","#foreign '"+name+"' is outside the script API; a realm script reaches native code only through a #script_api unit","call a procedure of the script API instead");valid=false;continue;}
    if(verdict==2){error_at(file->src,p->loc,"E0984","'"+name+"' is exported, but a realm script exports only its handlers, from its own unit","the handlers are "+names);valid=false;continue;}
    if(verdict==3){error_at(file->src,p->loc,"E0984","a realm script has no main; the engine calls its handlers","the handlers are "+names);valid=false;continue;}
    if(kind!=1||!p->export_c)continue;
    // A handler: (me: u64, mind: [] State, then its own parameters), no result.
    std::string want="(me: u64, mind: [] State";
    int32_t extra=0;for(;extra<2;extra++){const uint32_t k=SP_handler_param(handler,extra);if(!k)break;want+=k==1?", other: u64":k==2?", amount: f32":", timer: s32";}
    want+=")";
    bool shape_ok=p->ret==&T_VOID&&p->params.count==2+extra&&p->params[0].type==&T_U64;
    for(int32_t k=0;shape_ok&&k<extra;k++){const uint32_t want_kind=SP_handler_param(handler,k);Type t=p->params[2+k].type;shape_ok=want_kind==1?t==&T_U64:want_kind==2?t==&T_F32:t==&T_S32;}
    if(!shape_ok){error_at(file->src,p->loc,"E0984","handler '"+name+"' takes "+want+" and returns nothing","write "+name+" :: "+want+" #export_c #effects(reads, writes, traps) { ... }");valid=false;continue;}
    Type view=p->params[1].type;
    const bool fixed=view->kind==TypeKind::view&&view->length==0&&view->elem&&view->elem->kind==TypeKind::struct_&&view->elem->struct_decl&&view->elem->struct_decl->persisted&&script_unit_kind(file,view->elem->struct_decl->loc)==1;
    if(!fixed){error_at(file->src,p->params[1].loc,"E0985","handler '"+name+"' takes its state as a writable view of a #persisted struct the script declares","declare Mind :: struct #persisted { ... } with scalars, enums and fixed arrays, and take mind: [] Mind");valid=false;continue;}
    if(state&&state!=view->elem){error_at(file->src,p->params[1].loc,"E0985","a realm script has one state record; '"+name+"' takes "+std::string(type_name(view->elem))+" where another handler takes "+std::string(type_name(state)),"give every handler the same state type");valid=false;continue;}
    state=view->elem;handlers[(size_t)handler]=p;
  }
  bool any=false;for(const auto *h:handlers)any=any||h;
  if(valid&&!any){error_at(file->src,script_loc,"E0984","realm script '"+units[0]->script_name+"' exports no handler","the handlers are "+names);valid=false;}
  if(!valid)return false;
  // No recursion from any procedure the script declares.
  EffectFacts f{file,true};f.collect();const size_t n=f.procedures.size();
  std::vector<coax_t_SP_Edge> edges;for(const auto &e:f.edges)edges.push_back({e.from,e.to});
  std::vector<uint8_t> seen(n);std::vector<int64_t> stack(n),cursor(n);
  for(size_t root=0;root<n;root++){
    const auto *p=f.procedures[root];if(script_unit_kind(file,p->loc)!=1||is_check(p))continue;
    const int64_t at=SP_cycle((int64_t)n,{edges.data(),(int64_t)edges.size()},(int64_t)root,{seen.data(),(int64_t)n},{stack.data(),(int64_t)n},{cursor.data(),(int64_t)n});
    if(at==-2){error_at(file->src,p->loc,"E0983","the script's call graph was refused");return false;}
    if(at<0)continue;
    error_at(file->src,p->loc,"E0983","realm script procedure '"+to_std(p->name)+"' reaches recursion through '"+to_std(f.procedures[(size_t)at]->name)+"'","a realm script's stack has a known bound: use a loop over a fixed array instead");
    return false;
  }
  if(shape){
    shape->name=units[0]->script_name;shape->handlers=handlers;shape->state=state;
    // The imports some handler reaches: a breadth-first walk of the call edges.
    std::vector<uint8_t> reached(n,0);std::vector<size_t> work;
    for(size_t i=0;i<n;i++)for(const auto *h:handlers)if(h&&f.procedures[i]==h&&!reached[i]){reached[i]=1;work.push_back(i);}
    while(!work.empty()){const size_t at=work.back();work.pop_back();for(const auto &e:f.edges)if((size_t)e.from==at&&!reached[(size_t)e.to]){reached[(size_t)e.to]=1;work.push_back((size_t)e.to);}}
    for(const auto *p:file->procs)if(p->foreign)for(size_t i=0;i<n;i++)if(f.procedures[i]==p&&reached[i])shape->imports.push_back(p);
  }
  return true;
#endif
}

// `coax script FILE`: the manifest (coax.script.v1) of a realm script, or with
// --face the C that gives its module flat exports: rs_abi, rs_state,
// rs_state_size, rs_slots and one rs_<handler> for each handler it declares.
// The state of every thing a script drives is one static array in the module.
static bool script_report(const File *file,bool face,std::string *text) {
#ifdef COAX_BOOTSTRAP_IMPORTER
  (void)file;(void)face;(void)text;
  fprintf(stderr,"coax: realm scripts are unavailable in the bootstrap compiler\n");return false;
#else
  if(!script_compilation(file)){fprintf(stderr,"coax: not a realm script: the entry file declares no #script \"name\";\n");return false;}
  ScriptShape shape;if(!script_profile(file,&shape))return false;
  std::string out;
  if(face){
    const std::string record=c_type(shape.state);
    out="/* Generated by `coax script --face`: the flat exports of realm script '"+shape.name+"'. */\n#include \"script.h\"\n#ifndef RS_SLOTS\n#define RS_SLOTS 64\n#endif\n#define RS_EXPORT(name) __attribute__((export_name(name)))\n";
    out+="static "+record+" rs_minds[RS_SLOTS];\n";
    out+="RS_EXPORT(\"rs_abi\") int32_t rs_abi(void) { return 1; }\n";
    out+="RS_EXPORT(\"rs_state\") int32_t rs_state(void) { return (int32_t)(uintptr_t)rs_minds; }\n";
    out+="RS_EXPORT(\"rs_state_size\") int32_t rs_state_size(void) { return (int32_t)sizeof("+record+"); }\n";
    out+="RS_EXPORT(\"rs_slots\") int32_t rs_slots(void) { return RS_SLOTS; }\n";
    for(size_t h=0;h<shape.handlers.size();h++){
      const auto *p=shape.handlers[h];if(!p)continue;
      const std::string name=to_std(p->name);std::string params,args;
      for(int32_t k=2;k<p->params.count;k++){params+=", "+c_type(p->params[k].type)+" a"+std::to_string(k);args+=", a"+std::to_string(k);}
      out+="RS_EXPORT(\"rs_"+name+"\") void rs_"+name+"(uint64_t me, int32_t slot"+params+") { if ((uint32_t)slot >= RS_SLOTS) __builtin_trap(); "+name+"(me, ("+c_type(p->params[1].type)+"){&rs_minds[slot], 1}"+args+"); }\n";
    }
  }else{
    out="{\"schema\":\"coax.script.v1\",\"name\":"+json_string(shape.name)+",\"handlers\":[";
    bool comma=false;
    for(const auto *p:shape.handlers)if(p){out+=(comma?",":"")+json_string(to_std(p->name));comma=true;}
    out+="],\"state\":{\"type\":"+json_string(type_name(shape.state))+",\"size\":"+std::to_string(shape.state->size)+",\"align\":"+std::to_string(shape.state->align)+",\"fields\":[";
    // The record's own fields, so a code swap keeps each one whose name, type and size are unchanged.
    comma=false;
    for(const auto &field:shape.state->struct_decl->fields){
      out+=(comma?",":"")+std::string("{\"name\":")+json_string(to_std(field.name))+",\"type\":"+json_string(type_name(field.type))+",\"at\":"+std::to_string(field.offset)+",\"size\":"+std::to_string(field.type->size)+"}";comma=true;
    }
    out+="]},\"imports\":[";
    comma=false;
    for(const auto *p:shape.imports){
      out+=(comma?",":"")+std::string("{\"name\":")+json_string(to_std(p->name))+",\"effects\":[";comma=true;
      bool inner=false;for(const auto &e:p->effect_names){const std::string name=to_std(e.name);if(name=="foreign")continue;out+=(inner?",":"")+json_string(name);inner=true;}
      out+="]}";
    }
    out+="]}\n";
  }
  *text=std::move(out);return true;
#endif
}

static bool effects_report(const Source *,const File *file,const EmitOptions &opts,const std::string &selected,std::string *text) {
#ifdef COAX_BOOTSTRAP_IMPORTER
  (void)opts;(void)selected;(void)text;
  fprintf(stderr,"coax: effects inventory is unavailable in the bootstrap compiler\n");return false;
#else
  EffectFacts f{file};f.collect();const size_t n=f.procedures.size();
  concurrency_detail::LockGraphSummary lock_summary;
  concurrency_detail::build_lock_graph_summary(file,opts,&lock_summary);
  for(const ProcDecl *lp:file->procs)if(lp)concurrency_detail::check_locks_and_guards_proc(file,lp,&lock_summary,false);
  std::vector<coax_t_EF_Edge> edges;for(const auto &e:f.edges)edges.push_back({e.from,e.to});
  std::vector<coax_t_EF_Site> sites;for(const auto &s:f.sites)sites.push_back({s.procedure,s.kind});
  std::vector<int64_t> parent(n),via(n),queue(n),degree(n),witness(9);
  std::vector<size_t> roots;
  for(size_t i=0;i<n;i++)if(selected.empty()||to_std(f.procedures[i]->name)==selected)roots.push_back(i);
  if(!selected.empty()&&roots.empty()){fprintf(stderr,"coax: effects procedure '%s' was not found\n",selected.c_str());return false;}
  size_t uninstantiated=0;for(const ProcDecl *t:file->generics){bool used=false;for(const ProcDecl *p:file->procs)used=used||p->origin==t;if(!used)uninstantiated++;}
  const char *names[]={"host_io","foreign_call","unknown_effects","may_trap","borrowed_read","borrowed_write","intrinsic_resources_unqualified","uninitialized_storage","address_observation"};
  std::string out="{\"schema\":\"coax.effects.v1\",\"status\":\"inspected\",\"profile\":{\"arithmetic\":"+json_string(opts.wrapping?"wrapping":"checked")+"},\"scope\":\"conservative checked-AST may-effects, not R11 completion or bounded admission\",\"unknown_policy\":\"foreign resources, intrinsic implementations and borrowed regions remain unqualified; absence of a bit is not an allocation or blocking proof\",\"uninstantiated_templates\":"+std::to_string(uninstantiated)+",\"generic_templates\":"+std::to_string(file->generics.count)+",\"procedure_count\":"+std::to_string(n)+",\"edge_count\":"+std::to_string(f.edges.size())+",\"site_count\":"+std::to_string(f.sites.size());
  out+=",\"sources\":[";bool source_comma=false;for(const auto &u:file->src->units){out+=(source_comma?",":"")+std::string("{\"unit\":")+json_string(u->canonical)+",\"sha256\":"+json_string(unit_text_sha(*u))+"}";source_comma=true;}out+="],\"procedures\":[";
  bool comma=false;
  for(size_t root:roots){
    auto r=EF_trace((int64_t)n,{edges.data(),(int64_t)edges.size()},{sites.data(),(int64_t)sites.size()},(int64_t)root,
      {parent.data(),(int64_t)n},{via.data(),(int64_t)n},{queue.data(),(int64_t)n},{degree.data(),(int64_t)n},{witness.data(),9},opts.wrapping,f.aliases(parent,via,queue,degree,witness));
    if(r.status){fprintf(stderr,"coax: effects inventory refused graph/capacity status %u\n",r.status);return false;}
    const auto *p=f.procedures[root];out+=(comma?",":"")+std::string("{\"id\":")+std::to_string(root)+",\"name\":"+json_string(to_std(p->name))+",\"instance_key\":"+json_string(to_std(p->key))+",\"declaration\":"+f.location(p->loc)+",\"generic_instance\":"+(p->origin?"true":"false")+",\"effects_mask\":"+std::to_string(r.effects)+",\"reachable_procedures\":"+std::to_string(r.reached)+",\"reachable_recursion\":"+(r.recursive?"true":"false")+",\"acyclic_removed\":"+std::to_string(r.acyclic_removed)+",\"effects\":[";comma=true;
    bool bit_comma=false;
    for(int bit=0;bit<9;bit++)if(r.effects&EF_bit(bit)){
      size_t at=(size_t)witness[(size_t)bit];const auto &site=f.sites.at(at);std::vector<int64_t> path;
      for(int64_t node=site.procedure;node!=-1;node=parent.at((size_t)node))path.push_back(node);
      std::reverse(path.begin(),path.end());out+=(bit_comma?",":"")+std::string("{\"kind\":")+json_string(names[bit])+",\"site_kind\":"+std::to_string(site.kind)+",\"site\":"+f.location(f.site_locations[at])+",\"path\":[";bit_comma=true;
      bool path_comma=false;for(int64_t node:path){const auto *callee=f.procedures[(size_t)node];out+=(path_comma?",":"")+std::string("{\"procedure\":")+std::to_string(node)+",\"name\":"+json_string(to_std(callee->name))+",\"instance_key\":"+json_string(to_std(callee->key))+",\"declaration\":"+f.location(callee->loc);if(via[(size_t)node]>=0)out+=",\"call\":"+f.location(f.edge_locations[(size_t)via[(size_t)node]]);out+="}";path_comma=true;}out+="]}";
    }
    auto ml_it=lock_summary.min_level.find(p);
    out+="],\"min_acquired_lock_level\":"+(ml_it!=lock_summary.min_level.end()?std::to_string(ml_it->second):std::string("null"))+",\"held_lock_intervals\":[";
    auto iv_it=lock_summary.intervals.find(p);
    if(iv_it!=lock_summary.intervals.end()){
      for(size_t k=0;k<iv_it->second.size();k++){
        const auto &iv=iv_it->second[k];
        if(k)out+=",";
        out+="{\"guard\":"+json_string(iv.guard)+",\"level\":"+std::to_string(iv.level)+",\"begin_line\":"+std::to_string(iv.begin_line)+",\"end_line\":"+std::to_string(iv.end_line)+"}";
      }
    }
    out+="]}";
  }
  out+="]}\n";*text=std::move(out);return true;
#endif
}

static bool trust_report(const Source *,const File *file,const EmitOptions &opts,const std::string &selected,const std::string &compiler_sha,std::string *text) {
#ifdef COAX_BOOTSTRAP_IMPORTER
  (void)file;(void)opts;(void)selected;(void)compiler_sha;(void)text;
  fprintf(stderr,"coax: trust manifest is unavailable in the bootstrap compiler\n");return false;
#else
  EffectFacts f{file};f.collect();const size_t n=f.procedures.size();
  std::vector<coax_t_EF_Edge> edges;edges.reserve(f.edges.size());
  for(const auto &e:f.edges)edges.push_back({e.from,e.to});
  std::vector<coax_t_EF_Site> sites;sites.reserve(f.sites.size());
  for(const auto &s:f.sites)sites.push_back({s.procedure,s.kind});
  std::unordered_set<const ProcDecl *> check_procs;
  check_procs.reserve((size_t)file->checks.count*2+8);
  for(const auto *c:file->checks)if(c->proc)check_procs.insert(c->proc);

  auto proc_unit=[&](const ProcDecl *p)->std::string{
    const auto *u=source_unit_at(file->src,p->loc);return u?u->canonical:std::string();
  };
  auto proc_less=[&](size_t a,size_t b){
    const auto *pa=f.procedures[a],*pb=f.procedures[b];
    const std::string na=to_std(pa->name),nb=to_std(pb->name);
    if(na!=nb)return na<nb;
    const std::string ka=to_std(pa->key),kb=to_std(pb->key);
    if(ka!=kb)return ka<kb;
    const std::string ua=proc_unit(pa),ub=proc_unit(pb);
    if(ua!=ub)return ua<ub;
    const auto la=source_point(file->src,pa->loc).loc,lb=source_point(file->src,pb->loc).loc;
    if(la.line!=lb.line)return la.line<lb.line;
    if(la.col!=lb.col)return la.col<lb.col;
    return a<b;
  };
  auto is_product_proc=[&](const ProcDecl *p){
    return !p->foreign&&!p->check_unit&&!check_procs.count(p)&&!f.transaction_roots.count(p);
  };

  std::vector<size_t> roots;
  if(!selected.empty()){
    for(size_t i=0;i<n;i++)if(to_std(f.procedures[i]->name)==selected)roots.push_back(i);
    if(roots.empty()){fprintf(stderr,"coax: trust procedure '%s' was not found\n",selected.c_str());return false;}
  }else{
    for(size_t i=0;i<n;i++){
      const auto *p=f.procedures[i];if(!is_product_proc(p))continue;
      if((!opts.library&&str_eq(p->name,"main"))||(p->root_source&&(p->export_c||p->bpf_sec.count!=0)))roots.push_back(i);
    }
    if(roots.empty())for(size_t i=0;i<n;i++)if(is_product_proc(f.procedures[i])&&f.procedures[i]->root_source)roots.push_back(i);
    if(roots.empty())for(size_t i=0;i<n;i++){const auto *p=f.procedures[i];if(is_product_proc(p)&&(p->export_c||p->bpf_sec.count!=0))roots.push_back(i);}
    if(roots.empty())for(size_t i=0;i<n;i++)if(is_product_proc(f.procedures[i]))roots.push_back(i);
  }
  std::sort(roots.begin(),roots.end(),proc_less);

  std::vector<int64_t> parent(n),via(n),queue(n),degree(n),witness(9);
  std::vector<uint8_t> reached(n,0);
  struct RootSummary { size_t index; int64_t reached; bool recursive; };
  std::vector<RootSummary> root_rows;root_rows.reserve(roots.size());
  std::map<size_t,std::vector<std::string>> foreign_witness;

  for(size_t root:roots){
    auto r=EF_trace((int64_t)n,{edges.data(),(int64_t)edges.size()},{sites.data(),(int64_t)sites.size()},(int64_t)root,
      {parent.data(),(int64_t)n},{via.data(),(int64_t)n},{queue.data(),(int64_t)n},{degree.data(),(int64_t)n},{witness.data(),9},opts.wrapping,f.aliases(parent,via,queue,degree,witness));
    if(r.status){fprintf(stderr,"coax: trust manifest refused graph/capacity status %u\n",r.status);return false;}
    root_rows.push_back({root,r.reached,r.recursive});
    for(size_t node=0;node<n;node++){
      if(parent[node]==-2)continue;
      reached[node]=1;
      if(!f.procedures[node]->foreign)continue;
      std::vector<int64_t> chain;
      for(int64_t at=(int64_t)node;at!=-1;at=parent.at((size_t)at))chain.push_back(at);
      std::reverse(chain.begin(),chain.end());
      std::vector<std::string> names;names.reserve(chain.size());
      for(int64_t at:chain)names.push_back(to_std(f.procedures[(size_t)at]->name));
      auto it=foreign_witness.find(node);
      if(it==foreign_witness.end()||std::make_pair(names.size(),names)<std::make_pair(it->second.size(),it->second))
        foreign_witness[node]=std::move(names);
    }
  }

  auto declared_effects_json=[](const ProcDecl *p){
    std::vector<std::string> names;
    for(const auto &e:p->effect_names)names.push_back(to_std(e.name));
    std::sort(names.begin(),names.end());
    names.erase(std::unique(names.begin(),names.end()),names.end());
    std::string out="[";
    for(size_t i=0;i<names.size();i++)out+=(i?",":"")+json_string(names[i]);
    return out+"]";
  };
  auto declared_syscalls_vec=[](const ProcDecl *p){
    std::vector<std::string> names;
    for(const auto &s:p->syscall_names)names.push_back(to_std(s.name));
    std::sort(names.begin(),names.end());
    names.erase(std::unique(names.begin(),names.end()),names.end());
    return names;
  };
  auto string_vec_json=[](const std::vector<std::string> &names){
    std::string out="[";
    for(size_t i=0;i<names.size();i++)out+=(i?",":"")+json_string(names[i]);
    return out+"]";
  };
  auto signature_text=[](const ProcDecl *p){
    std::string sig="(";
    for(int32_t k=0;k<p->params.count;k++){
      if(k)sig+=", ";
      sig+=to_std(p->params[k].name)+": "+type_name(p->params[k].type);
    }
    sig+=")";
    if(p->ret&&p->ret!=&T_VOID)sig+=std::string(" -> ")+type_name(p->ret);
    return sig;
  };

  std::vector<const SourceUnit *> sorted_units;sorted_units.reserve(file->src->units.size());
  for(const auto &u:file->src->units)sorted_units.push_back(u.get());
  std::sort(sorted_units.begin(),sorted_units.end(),[](const SourceUnit *a,const SourceUnit *b){return a->canonical<b->canonical;});

  std::vector<size_t> foreign_nodes;foreign_nodes.reserve(foreign_witness.size());
  for(const auto &[node,_]:foreign_witness)foreign_nodes.push_back(node);
  std::sort(foreign_nodes.begin(),foreign_nodes.end(),proc_less);

  struct WrappingUnit { std::set<std::string> procs; size_t overflow_sites = 0; };
  std::map<std::string,WrappingUnit> wrapping_by_unit;
  if(opts.wrapping){
    for(size_t i=0;i<n;i++){
      if(!reached[i]||f.procedures[i]->foreign)continue;
      const auto *u=source_unit_at(file->src,f.procedures[i]->loc);
      if(u)wrapping_by_unit[u->canonical].procs.insert(to_std(f.procedures[i]->name));
    }
    for(const auto &s:f.sites){
      if(s.kind!=10||s.procedure<0||(size_t)s.procedure>=n||!reached[(size_t)s.procedure])continue;
      const auto *u=source_unit_at(file->src,f.procedures[(size_t)s.procedure]->loc);
      if(u)wrapping_by_unit[u->canonical].overflow_sites++;
    }
  }

  struct EquivalentMutant { std::string unit; int32_t line=0; std::string procedure,reason; bool has_reason=false; };
  std::vector<EquivalentMutant> eq_mutants;
  std::set<std::tuple<std::string,int32_t,int32_t>> scanned_spans;
  for(size_t i=0;i<n;i++){
    if(!reached[i])continue;
    const auto *p=f.procedures[i];
    if(!p->authority||p->foreign||p->check_unit||check_procs.count(p)||f.transaction_roots.count(p))continue;
    bool generated=false;
    for(const GeneratedRegion &region:file->src->generated)if(p->loc.offset>=region.start&&p->loc.offset<region.end){generated=true;break;}
    if(generated)continue;
    const SourceUnit *u=source_unit_at(file->src,p->loc);
    if(!u||p->end<=p->loc.offset||p->loc.offset<u->begin||p->end>u->end||(size_t)(p->end-u->begin)>u->text.size())continue;
    const int32_t start=p->loc.offset-u->begin;
    int32_t stop=p->end-u->begin;
    size_t tail=(size_t)stop;
    while(tail<u->text.size()&&(u->text[tail]==' '||u->text[tail]=='\t'))tail++;
    if(tail+1<u->text.size()&&u->text[tail]=='/'&&u->text[tail+1]=='/'){
      while(tail<u->text.size()&&u->text[tail]!='\n')tail++;
      stop=(int32_t)tail;
    }
    if(!scanned_spans.emplace(u->canonical,start,stop).second)continue;
    const std::string proc_name=to_std(p->origin?p->origin->name:p->name);
    int32_t line=1;
    for(int32_t k=0;k<start;k++)if(u->text[(size_t)k]=='\n')line++;
    const std::string &t=u->text;
    size_t at=(size_t)start,end=(size_t)stop;
    int block=0;
    while(at<end){
      if(t[at]=='\n'){line++;at++;continue;}
      if(block){
        if(at+1<end&&t[at]=='/'&&t[at+1]=='*'){block++;at+=2;}
        else if(at+1<end&&t[at]=='*'&&t[at+1]=='/'){block--;at+=2;}
        else at++;
        continue;
      }
      if(t[at]=='"'||t[at]=='\''){
        const char quote=t[at++];
        while(at<end){
          if(t[at]=='\n'){line++;at++;break;}
          if(t[at]=='\\'){at++;if(at<end){if(t[at]=='\n')line++;at++;}}
          else if(t[at++]==quote)break;
        }
        continue;
      }
      if(at+1<end&&t[at]=='/'&&t[at+1]=='*'){block++;at+=2;continue;}
      if(at+1<end&&t[at]=='/'&&t[at+1]=='/'){
        size_t line_end=at;
        while(line_end<t.size()&&t[line_end]!='\n')line_end++;
        static constexpr const char MARKER[]="// mutant: equivalent";
        constexpr size_t MARKER_LEN=sizeof(MARKER)-1;
        if(line_end-at>=MARKER_LEN&&t.compare(at,MARKER_LEN,MARKER)==0){
          const size_t after=at+MARKER_LEN;
          if(after==line_end||t[after]==' '||t[after]=='\t'||t[after]=='\r'||t[after]==':'){
            size_t r0=after;
            if(r0<line_end&&t[r0]==':')r0++;
            while(r0<line_end&&(t[r0]==' '||t[r0]=='\t'||t[r0]=='\r'))r0++;
            size_t r1=line_end;
            while(r1>r0&&(t[r1-1]==' '||t[r1-1]=='\t'||t[r1-1]=='\r'))r1--;
            std::string reason=t.substr(r0,r1-r0);
            bool has_alnum=false;
            for(unsigned char ch:reason)if(std::isalnum(ch)){has_alnum=true;break;}
            eq_mutants.push_back({u->canonical,line,proc_name,std::move(reason),has_alnum});
          }
        }
        at=line_end<end?line_end:end;
        continue;
      }
      at++;
    }
  }
  std::sort(eq_mutants.begin(),eq_mutants.end(),[](const EquivalentMutant &a,const EquivalentMutant &b){
    if(a.unit!=b.unit)return a.unit<b.unit;
    if(a.line!=b.line)return a.line<b.line;
    if(a.procedure!=b.procedure)return a.procedure<b.procedure;
    return a.reason<b.reason;
  });

  size_t reachable_count=0,authority_count=0;
  for(size_t i=0;i<n;i++){
    if(!reached[i])continue;
    reachable_count++;
    if(f.procedures[i]->authority&&!f.procedures[i]->foreign)authority_count++;
  }

  concurrency_detail::LockGraphSummary trust_locks;
  concurrency_detail::build_lock_graph_summary(file,opts,&trust_locks);
  std::string out="{\"schema\":\"coax.trust.v1\",\"compiler\":{\"version\":"+json_string(COAX_RELEASE_VERSION)+",\"sha256\":"+(compiler_sha.empty()?std::string("null"):json_string(compiler_sha))+"},\"profile\":{\"arithmetic\":"+json_string(opts.wrapping?"wrapping":"checked")+"},\"roots\":[";
  bool comma=false;
  for(const auto &row:root_rows){
    const auto *p=f.procedures[row.index];
    auto ml_it=trust_locks.min_level.find(p);
    out+=(comma?",":"")+std::string("{\"name\":")+json_string(to_std(p->name))+",\"instance_key\":"+json_string(to_std(p->key))+",\"declaration\":"+f.location(p->loc)+",\"generic_instance\":"+(p->origin?"true":"false")+",\"export_c\":"+(p->export_c?"true":"false")+",\"authority\":"+(p->authority?"true":"false")+",\"effects\":"+declared_effects_json(p)+",\"min_acquired_lock_level\":"+(ml_it!=trust_locks.min_level.end()?std::to_string(ml_it->second):std::string("null"))+",\"reachable_procedures\":"+std::to_string(row.reached)+",\"reachable_recursion\":"+(row.recursive?"true":"false")+"}";
    comma=true;
  }
  out+="],\"sources\":[";
  comma=false;
  for(const auto *u:sorted_units){
    out+=(comma?",":"")+std::string("{\"path\":")+json_string(u->canonical)+",\"sha256\":"+json_string(unit_text_sha(*u))+",\"authority\":"+(u->authority?"true":"false")+",\"module\":"+(u->module.empty()?std::string("null"):json_string(u->module))+",\"arithmetic\":"+json_string(opts.wrapping?"wrapping":"checked")+"}";
    comma=true;
  }
  std::set<std::string> syscalls_union_set;
  out+="],\"foreign_assumptions\":[";
  comma=false;
  for(size_t node:foreign_nodes){
    const auto *p=f.procedures[node];
    const auto &wpath=foreign_witness.at(node);
    const std::vector<std::string> sc_vec=declared_syscalls_vec(p);
    for(const auto &sc:sc_vec)syscalls_union_set.insert(sc);
    out+=(comma?",":"")+std::string("{\"name\":")+json_string(to_std(p->name))+",\"declaration\":"+f.location(p->loc)+",\"signature\":"+json_string(signature_text(p))+",\"effects\":"+declared_effects_json(p)+",\"stack_bound_bytes\":"+(p->has_stack_bound?std::to_string(p->stack_bound):std::string("null"))+",\"syscalls\":"+string_vec_json(sc_vec)+",\"witness_path\":[";
    for(size_t k=0;k<wpath.size();k++)out+=(k?",":"")+json_string(wpath[k]);
    out+="]}";
    comma=true;
  }
  const std::vector<std::string> syscalls_union(syscalls_union_set.begin(),syscalls_union_set.end());
  out+="],\"allowed_syscalls_union\":"+string_vec_json(syscalls_union)+",\"unsafe_blocks\":[],\"arithmetic_exemptions\":[";
  comma=false;
  for(const auto &[unit,info]:wrapping_by_unit){
    out+=(comma?",":"")+std::string("{\"unit\":")+json_string(unit)+",\"arithmetic\":\"wrapping\",\"procedures\":[";
    bool pcomma=false;
    for(const auto &pname:info.procs){out+=(pcomma?",":"")+json_string(pname);pcomma=true;}
    out+="],\"overflow_sites\":"+std::to_string(info.overflow_sites)+"}";
    comma=true;
  }
  out+="],\"equivalent_mutants\":[";
  comma=false;
  for(const auto &m:eq_mutants){
    out+=(comma?",":"")+std::string("{\"unit\":")+json_string(m.unit)+",\"line\":"+std::to_string(m.line)+",\"procedure\":"+json_string(m.procedure)+",\"reason\":"+json_string(m.reason)+",\"has_reason\":"+(m.has_reason?"true":"false")+"}";
    comma=true;
  }
  out+="],\"summary\":{\"root_count\":"+std::to_string(root_rows.size())+",\"reachable_procedures\":"+std::to_string(reachable_count)+",\"authority_procedures\":"+std::to_string(authority_count)+",\"foreign_count\":"+std::to_string(foreign_nodes.size())+",\"unsafe_count\":0,\"wrapping_units\":"+std::to_string(wrapping_by_unit.size())+",\"equivalent_mutant_count\":"+std::to_string(eq_mutants.size())+"}}\n";
  *text=std::move(out);return true;
#endif
}

bool stack_admit(const File *file, const EmitOptions &opts) {
  if (!opts.quantity_device) return true;
  bool ok = true;
  for (const ProcDecl *p : file->generics) {
    if (p->has_stack_bound) {
      error_at(file->src, p->stack_bound_loc, "E0949",
               "#stack_bound is only supported on host C11 targets, not device shaders or GPU kernels",
               "remove #stack_bound on device procedures or verify stack bounds on host C11 builds");
      ok = false;
    }
  }
  for (const ProcDecl *p : file->procs) {
    if (p->origin) continue;
    if (p->has_stack_bound) {
      error_at(file->src, p->stack_bound_loc, "E0949",
               "#stack_bound is only supported on host C11 targets, not device shaders or GPU kernels",
               "remove #stack_bound on device procedures or verify stack bounds on host C11 builds");
      ok = false;
    }
  }
  return ok;
}

namespace {
struct SuSymbolRecord {
  bool present = false;
  int64_t main_bytes = 0;
  int64_t clone_bytes = 0;
  int64_t part_bytes = 0;
  bool is_dynamic = false;
  std::string qualifier;
  int64_t bytes() const { return std::max(main_bytes, clone_bytes) + part_bytes; }
};

int run_captured_process(const std::vector<std::string> &args, std::string *out_str, std::string *err_str) {
  if (out_str) out_str->clear();
  if (err_str) err_str->clear();
  int out_pipe[2] = {-1, -1};
  int err_pipe[2] = {-1, -1};
  if (pipe(out_pipe) != 0) return -1;
  if (pipe(err_pipe) != 0) { close(out_pipe[0]); close(out_pipe[1]); return -1; }
  fcntl(out_pipe[0], F_SETFD, FD_CLOEXEC);
  fcntl(out_pipe[1], F_SETFD, FD_CLOEXEC);
  fcntl(err_pipe[0], F_SETFD, FD_CLOEXEC);
  fcntl(err_pipe[1], F_SETFD, FD_CLOEXEC);

  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  posix_spawn_file_actions_adddup2(&actions, out_pipe[1], STDOUT_FILENO);
  posix_spawn_file_actions_adddup2(&actions, err_pipe[1], STDERR_FILENO);
  posix_spawn_file_actions_addclose(&actions, out_pipe[0]);
  posix_spawn_file_actions_addclose(&actions, out_pipe[1]);
  posix_spawn_file_actions_addclose(&actions, err_pipe[0]);
  posix_spawn_file_actions_addclose(&actions, err_pipe[1]);

  std::vector<char *> argv;
  argv.reserve(args.size() + 1);
  for (const std::string &a : args) argv.push_back(const_cast<char *>(a.c_str()));
  argv.push_back(nullptr);

  pid_t pid = -1;
  const int sp_err = posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), environ);
  posix_spawn_file_actions_destroy(&actions);
  close(out_pipe[1]);
  close(err_pipe[1]);
  if (sp_err != 0) {
    close(out_pipe[0]);
    close(err_pipe[0]);
    return 127;
  }

  auto drain_fd = [](int fd, std::string *dst) {
    char buf[4096];
    for (;;) {
      ssize_t n = read(fd, buf, sizeof buf);
      if (n < 0) { if (errno == EINTR) continue; break; }
      if (n == 0) break;
      if (dst) dst->append(buf, (size_t)n);
    }
    close(fd);
  };
  // Drain both pipes; stderr/stdout from cc -version/-dumpmachine/-c are small,
  // but read stderr on a helper thread if both are requested to avoid pipe deadlock.
  if (out_str && err_str) {
    std::thread err_reader([&] { drain_fd(err_pipe[0], err_str); });
    drain_fd(out_pipe[0], out_str);
    err_reader.join();
  } else {
    drain_fd(out_pipe[0], out_str);
    drain_fd(err_pipe[0], err_str);
  }

  int status = 0;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) return 1;
  }
  if (WIFEXITED(status)) return WEXITSTATUS(status);
  if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
  return 1;
}

struct CcStackMeta {
  std::string command;
  std::string version;
  std::string target;
};

bool query_cc_stack_meta(CcStackMeta *meta) {
  const char *cc_env = getenv("COAX_CC");
  const std::string cc = (cc_env && *cc_env) ? std::string(cc_env) : std::string("cc");
  const char *path_env = getenv("PATH");
  const std::string cache_key = cc + "\n" + (path_env ? std::string(path_env) : std::string());

  static std::mutex mu;
  static std::string cached_key;
  static CcStackMeta cached_meta;
  {
    std::lock_guard<std::mutex> lock(mu);
    if (!cached_key.empty() && cached_key == cache_key) {
      *meta = cached_meta;
      return true;
    }
  }

  std::string ver_out, ver_err, tgt_out, tgt_err;
  if (run_captured_process({cc, "--version"}, &ver_out, &ver_err) != 0 && ver_out.empty() && ver_err.empty()) {
    fprintf(stderr, "coax: cannot query C compiler '%s --version'\n", cc.c_str());
    return false;
  }
  const std::string &ver_src = !ver_out.empty() ? ver_out : ver_err;
  std::string first_line;
  for (char c : ver_src) {
    if (c == '\n' || c == '\r') {
      if (!first_line.empty()) break;
      continue;
    }
    first_line.push_back(c);
  }
  while (!first_line.empty() && (first_line.back() == ' ' || first_line.back() == '\t')) first_line.pop_back();

  if (run_captured_process({cc, "-dumpmachine"}, &tgt_out, &tgt_err) != 0 && tgt_out.empty()) {
    fprintf(stderr, "coax: cannot query C compiler target triple via '%s -dumpmachine'\n", cc.c_str());
    return false;
  }
  std::string triple;
  for (char c : tgt_out) {
    if (c == '\n' || c == '\r') {
      if (!triple.empty()) break;
      continue;
    }
    triple.push_back(c);
  }
  while (!triple.empty() && (triple.back() == ' ' || triple.back() == '\t')) triple.pop_back();

  meta->command = cc;
  meta->version = first_line;
  meta->target = triple;
  {
    std::lock_guard<std::mutex> lock(mu);
    cached_key = cache_key;
    cached_meta = *meta;
  }
  return true;
}

bool parse_su_text(const std::string &text, std::unordered_map<std::string, SuSymbolRecord> *out, std::string *err) {
  size_t pos = 0;
  const size_t n = text.size();
  while (pos < n) {
    size_t nl = text.find('\n', pos);
    if (nl == std::string::npos) nl = n;
    std::string_view line(text.data() + pos, nl - pos);
    pos = nl + 1;
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.remove_suffix(1);
    if (line.empty()) continue;

    const size_t t1 = line.find('\t');
    const size_t t2 = t1 == std::string_view::npos ? std::string_view::npos : line.find('\t', t1 + 1);
    if (t1 == std::string_view::npos || t2 == std::string_view::npos) {
      if (err) *err = "malformed -fstack-usage record: '" + std::string(line) + "'";
      return false;
    }
    const std::string_view f0 = line.substr(0, t1);
    const std::string_view f1 = line.substr(t1 + 1, t2 - (t1 + 1));
    std::string_view f2 = line.substr(t2 + 1);
    const size_t t3 = f2.find('\t');
    if (t3 != std::string_view::npos) f2 = f2.substr(0, t3);

    const size_t last_colon = f0.rfind(':');
    const std::string_view raw_sym = last_colon == std::string_view::npos ? f0 : f0.substr(last_colon + 1);
    if (raw_sym.empty() || f1.empty() || f2.empty()) {
      if (err) *err = "empty field in -fstack-usage record: '" + std::string(line) + "'";
      return false;
    }
    int64_t bytes = 0;
    for (char ch : f1) {
      if (ch < '0' || ch > '9') {
        if (err) *err = "non-integer frame size in -fstack-usage record: '" + std::string(line) + "'";
        return false;
      }
      const int64_t d = ch - '0';
      if (bytes > (INT64_MAX - d) / 10) {
        if (err) *err = "frame size overflow in -fstack-usage record: '" + std::string(line) + "'";
        return false;
      }
      bytes = bytes * 10 + d;
    }

    const size_t dot = raw_sym.find('.');
    const std::string base_sym(dot == std::string_view::npos ? raw_sym : raw_sym.substr(0, dot));
    const std::string_view suffix = dot == std::string_view::npos ? std::string_view() : raw_sym.substr(dot);
    auto &rec = (*out)[base_sym];
    rec.present = true;
    if (dot == std::string_view::npos) {
      rec.main_bytes = std::max(rec.main_bytes, bytes);
    } else if (suffix.find(".part.") != std::string_view::npos || suffix.find(".cold") != std::string_view::npos) {
      rec.part_bytes = std::max(rec.part_bytes, bytes);
    } else {
      rec.clone_bytes = std::max(rec.clone_bytes, bytes);
    }
    if (f2 != "static") {
      rec.is_dynamic = true;
      if (rec.qualifier.empty()) rec.qualifier = std::string(f2);
    } else if (rec.qualifier.empty()) {
      rec.qualifier = "static";
    }
  }
  return true;
}

bool compile_and_extract_su(const std::string &cc, const EmitOptions &c_opts, const std::string &c_source,
                            std::unordered_map<std::string, SuSymbolRecord> *su_out) {
  const char *tmp = getenv("TMPDIR");
  std::string dir = std::string(tmp && *tmp ? tmp : "/tmp");
  if (dir.back() != '/') dir += '/';
  dir += "coax-stack-XXXXXX";
  if (!mkdtemp(&dir[0])) {
    fprintf(stderr, "coax: cannot create temporary directory for -fstack-usage\n");
    return false;
  }
  struct DirCleanup {
    std::string path;
    ~DirCleanup() {
      std::error_code ec;
      std::filesystem::remove_all(path, ec);
    }
  } cleanup{dir};

  const std::string c_path = dir + "/unit.c";
  const std::string o_path = dir + "/unit.o";
  const std::string su_path = dir + "/unit.su";
  {
    std::ofstream cf(c_path, std::ios::binary);
    cf.write(c_source.data(), (std::streamsize)c_source.size());
    if (!cf.good()) {
      fprintf(stderr, "coax: cannot write temporary C source for -fstack-usage\n");
      return false;
    }
  }

  std::vector<std::string> args = {
      cc, "-std=c11", "-w", "-O" + std::to_string(c_opts.optimization),
      "-ffp-contract=off", "-fno-builtin-sin", "-fno-builtin-cos",
      "-fstack-usage", "-c", "-o", o_path, c_path
  };
  std::string cc_out, cc_err;
  const int rc = run_captured_process(args, &cc_out, &cc_err);
  if (rc != 0) {
    fprintf(stderr, "coax: C compiler '%s' failed under -fstack-usage (exit %d)%s%s\n",
            cc.c_str(), rc, cc_err.empty() ? "" : ": ", cc_err.c_str());
    return false;
  }

  std::string found_su = su_path;
  std::error_code ec;
  if (!std::filesystem::is_regular_file(found_su, ec)) {
    found_su.clear();
    for (const auto &entry : std::filesystem::directory_iterator(dir, ec)) {
      if (entry.is_regular_file(ec) && entry.path().extension() == ".su") {
        found_su = entry.path().string();
        break;
      }
    }
  }
  if (found_su.empty()) {
    fprintf(stderr, "coax: C compiler '%s' produced no .su output under -fstack-usage\n", cc.c_str());
    return false;
  }
  std::ifstream sf(found_su, std::ios::binary);
  if (!sf.good()) {
    fprintf(stderr, "coax: cannot read '%s'\n", found_su.c_str());
    return false;
  }
  std::string su_text((std::istreambuf_iterator<char>(sf)), std::istreambuf_iterator<char>());
  std::string parse_err;
  if (!parse_su_text(su_text, su_out, &parse_err)) {
    fprintf(stderr, "coax: %s\n", parse_err.c_str());
    return false;
  }
  return true;
}

struct StackWitnessStep {
  std::string proc;
  std::string c_symbol;
  std::string kind; // "coax" | "foreign"
  std::string file;
  int32_t line = 0;
  int64_t self_bytes = 0;
  int64_t cumulative_bytes = 0;
};

struct StackRootResult {
  const ProcDecl *proc = nullptr;
  std::string proc_name;
  std::string instance_key;
  std::string c_symbol;
  std::string file;
  int32_t line = 0;
  bool has_declared_bound = false;
  int64_t declared_bound = 0;
  std::string status; // "bounded" | "recursive" | "dynamic_frame" | "foreign_unbounded"
  int64_t self_bytes = 0;
  bool has_max_total = false;
  int64_t max_total_bytes = 0;
  bool has_within_bound = false;
  bool within_bound = false;
  std::string unbounded_reason;
  std::vector<StackWitnessStep> witness_chain;
  std::string unbounded_foreign_name;
  std::string dynamic_target_name;
};

struct StackAnalysisOutput {
  CcStackMeta cc_meta;
  std::string profile_name; // "debug" | "release"
  std::string opt_flag;     // "-O0" | "-O2" ...
  std::vector<StackRootResult> roots;
  bool bounds_ok = true;
};

bool analyze_stack_graph(const File *file, const EmitOptions &in_opts, bool match_build_defaults,
                         const std::string &selected_proc, bool enforce_declared_bounds,
                         StackAnalysisOutput *out) {
  EffectFacts f{file};
  f.collect();
  const size_t n_ef = f.procedures.size();

  std::unordered_set<const ProcDecl *> check_procs;
  check_procs.reserve((size_t)file->checks.count * 2 + 8);
  for (const auto *c : file->checks) if (c->proc) check_procs.insert(c->proc);

  auto proc_unit = [&](const ProcDecl *p) -> std::string {
    const auto *u = source_unit_at(file->src, p->loc);
    return u ? u->canonical : file->src->path;
  };

  bool has_main = false;
  for (const ProcDecl *p : file->procs) {
    if (!p->foreign && !p->check_unit && !check_procs.count(p) && str_eq(p->name, "main")) {
      has_main = true;
      break;
    }
  }

  EmitOptions c_opts = in_opts;
  c_opts.library = in_opts.library || !has_main;
  if (match_build_defaults && c_opts.development && c_opts.optimization == 0 && !c_opts.bpf) {
    c_opts.debug_info = true;
  }

  // Collect candidate concrete procedures (excluding check procs and synthetic #transaction pseudoprocs).
  std::vector<const ProcDecl *> all_procs;
  std::unordered_map<const ProcDecl *, size_t> proc_to_idx;
  for (size_t i = 0; i < n_ef; i++) {
    const ProcDecl *p = f.procedures[i];
    if (p->check_unit || check_procs.count(p) || f.transaction_roots.count(p)) continue;
    if (proc_to_idx.emplace(p, all_procs.size()).second) all_procs.push_back(p);
  }

  auto proc_idx_less = [&](size_t a, size_t b) {
    const ProcDecl *pa = all_procs[a], *pb = all_procs[b];
    const std::string na = to_std(pa->name), nb = to_std(pb->name);
    if (na != nb) return na < nb;
    const std::string ka = to_std(pa->key), kb = to_std(pb->key);
    if (ka != kb) return ka < kb;
    const std::string ua = proc_unit(pa), ub = proc_unit(pb);
    if (ua != ub) return ua < ub;
    const auto la = source_point(file->src, pa->loc).loc, lb = source_point(file->src, pb->loc).loc;
    if (la.line != lb.line) return la.line < lb.line;
    if (la.col != lb.col) return la.col < lb.col;
    return a < b;
  };

  std::vector<size_t> report_roots;
  if (!selected_proc.empty()) {
    for (size_t i = 0; i < all_procs.size(); i++) {
      if (to_std(all_procs[i]->name) == selected_proc) report_roots.push_back(i);
    }
    if (report_roots.empty()) {
      fprintf(stderr, "coax: stack procedure '%s' was not found\n", selected_proc.c_str());
      return false;
    }
  } else {
    for (size_t i = 0; i < all_procs.size(); i++) {
      const ProcDecl *p = all_procs[i];
      if (p->foreign) continue;
      if ((!c_opts.library && str_eq(p->name, "main")) ||
          (p->root_source && (p->export_c || p->bpf_sec.count != 0)) ||
          p->has_stack_bound) {
        report_roots.push_back(i);
      }
    }
    if (report_roots.empty()) {
      for (size_t i = 0; i < all_procs.size(); i++) {
        if (!all_procs[i]->foreign && all_procs[i]->root_source) report_roots.push_back(i);
      }
    }
    if (report_roots.empty()) {
      for (size_t i = 0; i < all_procs.size(); i++) {
        const ProcDecl *p = all_procs[i];
        if (!p->foreign && (p->export_c || p->bpf_sec.count != 0)) report_roots.push_back(i);
      }
    }
    if (report_roots.empty()) {
      for (size_t i = 0; i < all_procs.size(); i++) {
        if (!all_procs[i]->foreign) report_roots.push_back(i);
      }
    }
  }
  std::sort(report_roots.begin(), report_roots.end(), proc_idx_less);

  std::vector<size_t> bound_roots;
  if (enforce_declared_bounds) {
    for (size_t i = 0; i < all_procs.size(); i++) {
      if (!all_procs[i]->foreign && all_procs[i]->has_stack_bound) bound_roots.push_back(i);
    }
    std::sort(bound_roots.begin(), bound_roots.end(), proc_idx_less);
  }

  std::unordered_set<const ProcDecl *> keep_roots;
  for (size_t r : report_roots) keep_roots.insert(all_procs[r]);
  for (size_t r : bound_roots) keep_roots.insert(all_procs[r]);
  auto stmt_has_pf_sb = [](const Stmt *st, auto &self) -> bool {
    if (!st) return false;
    if (st->kind == StmtKind::parallel_for && st->has_stack_bound) return true;
    for (const Stmt *ch : st->body) if (self(ch, self)) return true;
    if (self(st->then_, self) || self(st->else_, self)) return true;
    for (const SwitchCase *arm : st->cases) if (self(arm->body, self)) return true;
    return false;
  };
  if (enforce_declared_bounds && file->has_parallel_for) {
    for (const ProcDecl *p : all_procs)
      if (!p->foreign && !p->check_unit && stmt_has_pf_sb(p->body, stmt_has_pf_sb)) keep_roots.insert(p);
  }

  if (!query_cc_stack_meta(&out->cc_meta)) return false;
  out->profile_name = (!c_opts.development || c_opts.optimization > 0) ? "release" : "debug";
  out->opt_flag = "-O" + std::to_string(c_opts.optimization);

  const StackCPlan c_plan = emit_c_for_stack(file, c_opts, keep_roots);
  std::unordered_map<std::string, SuSymbolRecord> su_map;
  if (!compile_and_extract_su(out->cc_meta.command, c_opts, c_plan.c_source, &su_map)) return false;

  auto su_bytes = [&](const std::string &sym) -> int64_t {
    if (sym.empty()) return 0;
    auto it = su_map.find(sym);
    return it == su_map.end() ? 0 : it->second.bytes();
  };
  auto su_dyn = [&](const std::string &sym, std::string *qual = nullptr) -> bool {
    if (sym.empty()) return false;
    auto it = su_map.find(sym);
    if (it == su_map.end() || !it->second.is_dynamic) return false;
    if (qual) *qual = it->second.qualifier;
    return true;
  };
  auto su_present = [&](const std::string &sym) -> bool {
    return !sym.empty() && su_map.count(sym) != 0;
  };

  struct GraphNode {
    const ProcDecl *proc = nullptr;
    bool is_foreign = false;
    bool is_runtime_helper = false;
    bool in_su = false;
    std::string proc_name;
    std::string instance_key;
    std::string c_symbol;
    std::string file;
    int32_t line = 0;
    int32_t col = 0;
    int64_t self_bytes = 0;
    int64_t foreign_wrapper_bytes = 0;
    bool is_dynamic = false;
    std::string dyn_qualifier;
  };

  std::unordered_map<const ProcDecl *, const StackProcCInfo *> cinfo_by_proc;
  for (const StackProcCInfo &ci : c_plan.procs) cinfo_by_proc[ci.proc] = &ci;

  std::vector<GraphNode> gnodes(all_procs.size());
  for (size_t i = 0; i < all_procs.size(); i++) {
    const ProcDecl *p = all_procs[i];
    GraphNode &gn = gnodes[i];
    gn.proc = p;
    gn.is_foreign = p->foreign;
    gn.proc_name = to_std(p->name);
    gn.instance_key = to_std(p->key);
    gn.file = proc_unit(p);
    const auto sp = source_point(file->src, p->loc).loc;
    gn.line = sp.line;
    gn.col = sp.col;

    const StackProcCInfo *ci = nullptr;
    auto cit = cinfo_by_proc.find(p);
    if (cit != cinfo_by_proc.end()) ci = cit->second;

    if (p->foreign) {
      gn.c_symbol = ci ? ci->c_symbol : to_std(p->name);
      const int64_t w_bytes = ci ? su_bytes(ci->wrapper_c_symbol) : 0;
      gn.foreign_wrapper_bytes = w_bytes;
      gn.self_bytes = p->has_stack_bound ? (w_bytes + p->stack_bound) : w_bytes;
      gn.in_su = true;
      if (ci) gn.is_dynamic = su_dyn(ci->wrapper_c_symbol, &gn.dyn_qualifier);
    } else if (c_plan.has_c_main_wrapper && str_eq(p->name, "main")) {
      gn.c_symbol = "main";
      gn.self_bytes = su_bytes("main") + su_bytes(c_plan.main_body_symbol);
      gn.in_su = su_present("main") || su_present(c_plan.main_body_symbol);
      std::string q1, q2;
      const bool d1 = su_dyn("main", &q1);
      const bool d2 = su_dyn(c_plan.main_body_symbol, &q2);
      gn.is_dynamic = d1 || d2;
      gn.dyn_qualifier = d1 ? q1 : q2;
    } else {
      gn.c_symbol = ci ? ci->c_symbol : (p->export_c || p->bpf_sec.count != 0 ? to_std(p->name) : "coax_p_" + to_std(p->name));
      gn.self_bytes = su_bytes(gn.c_symbol);
      gn.in_su = su_present(gn.c_symbol);
      gn.is_dynamic = su_dyn(gn.c_symbol, &gn.dyn_qualifier);
    }
  }

  const std::string entry_canon = file->src->units.empty() ? file->src->path : file->src->units[0]->canonical;
  std::unordered_map<std::string, size_t> helper_to_idx;
  auto ensure_helper_node = [&](const std::string &sym) -> size_t {
    auto it = helper_to_idx.find(sym);
    if (it != helper_to_idx.end()) return it->second;
    const size_t idx = gnodes.size();
    helper_to_idx.emplace(sym, idx);
    GraphNode gn;
    gn.is_runtime_helper = true;
    gn.proc_name = sym;
    gn.c_symbol = sym;
    gn.file = entry_canon;
    gn.line = 0;
    gn.col = 0;
    gn.in_su = su_present(sym);
    gn.self_bytes = su_bytes(sym);
    gn.is_dynamic = su_dyn(sym, &gn.dyn_qualifier);
    gnodes.push_back(std::move(gn));
    return idx;
  };
  for (const auto &[hsym, callees] : c_plan.runtime_helper_edges) {
    ensure_helper_node(hsym);
    for (const std::string &csym : callees) ensure_helper_node(csym);
  }
  for (const StackProcCInfo &ci : c_plan.procs) {
    for (const std::string &hsym : ci.helper_calls) ensure_helper_node(hsym);
  }

  const size_t total_nodes = gnodes.size();
  std::vector<std::vector<size_t>> adj(total_nodes);

  // 1. Coax call edges observed by EffectFacts.
  for (const auto &e : f.edges) {
    if (e.from < 0 || e.to < 0 || (size_t)e.from >= n_ef || (size_t)e.to >= n_ef) continue;
    auto iu = proc_to_idx.find(f.procedures[(size_t)e.from]);
    auto iv = proc_to_idx.find(f.procedures[(size_t)e.to]);
    if (iu != proc_to_idx.end() && iv != proc_to_idx.end()) adj[iu->second].push_back(iv->second);
  }
  // 2. Coax call edges inside #requires / #ensures contract expressions.
  for (size_t i = 0; i < all_procs.size(); i++) {
    const ProcDecl *p = all_procs[i];
    if (p->contracts.count == 0) continue;
    std::function<void(const Expr *)> scan_ce = [&](const Expr *e) {
      if (!e) return;
      if (e->kind == ExprKind::call && e->proc) {
        auto iv = proc_to_idx.find(e->proc);
        if (iv != proc_to_idx.end()) adj[i].push_back(iv->second);
      }
      scan_ce(e->lhs); scan_ce(e->rhs); scan_ce(e->third);
      for (const Expr *a : e->args) scan_ce(a);
      for (const FieldInit &fi : e->fields) scan_ce(fi.value);
    };
    for (const ContractClause &c : p->contracts) scan_ce(c.expr);
  }
  // 3. Synthetic C runtime helper calls from procedures and between runtime helpers.
  for (const StackProcCInfo &ci : c_plan.procs) {
    auto iu = proc_to_idx.find(ci.proc);
    if (iu == proc_to_idx.end()) continue;
    for (const std::string &hsym : ci.helper_calls) adj[iu->second].push_back(helper_to_idx.at(hsym));
  }
  for (const auto &[hsym, callees] : c_plan.runtime_helper_edges) {
    const size_t u = helper_to_idx.at(hsym);
    for (const std::string &csym : callees) adj[u].push_back(helper_to_idx.at(csym));
  }

  auto node_less = [&](size_t a, size_t b) {
    const GraphNode &ga = gnodes[a], &gb = gnodes[b];
    if (ga.is_runtime_helper != gb.is_runtime_helper) return !ga.is_runtime_helper;
    if (ga.proc_name != gb.proc_name) return ga.proc_name < gb.proc_name;
    if (ga.instance_key != gb.instance_key) return ga.instance_key < gb.instance_key;
    if (ga.file != gb.file) return ga.file < gb.file;
    if (ga.line != gb.line) return ga.line < gb.line;
    if (ga.col != gb.col) return ga.col < gb.col;
    return a < b;
  };
  for (size_t u = 0; u < total_nodes; u++) {
    auto &edges = adj[u];
    std::sort(edges.begin(), edges.end(), node_less);
    edges.erase(std::unique(edges.begin(), edges.end()), edges.end());
  }

  auto build_witness_steps = [&](const std::vector<size_t> &raw_path, bool bounded_mode) {
    std::vector<StackWitnessStep> steps;
    int64_t cum = 0;
    for (size_t k = 0; k < raw_path.size(); k++) {
      const size_t u = raw_path[k];
      const GraphNode &gn = gnodes[u];
      if (gn.is_runtime_helper && !gn.in_su && gn.self_bytes == 0 && !gn.is_dynamic) continue;
      int64_t step_self = gn.self_bytes;
      if (bounded_mode && gn.is_foreign && k + 1 < raw_path.size()) {
        // Non-terminal foreign contract wrapper calling a contract helper exceeding native bound.
        step_self = gn.foreign_wrapper_bytes;
      }
      cum += step_self;
      steps.push_back({gn.proc_name, gn.c_symbol, gn.is_foreign ? "foreign" : "coax", gn.file, gn.line, step_self, cum});
    }
    return steps;
  };

  auto shortest_self_cycle = [&](size_t start) -> std::vector<size_t> {
    std::vector<int64_t> parent(total_nodes, -2);
    std::vector<size_t> q;
    for (size_t nxt : adj[start]) {
      if (nxt == start) return {start, start};
      if (parent[nxt] == -2) {
        parent[nxt] = (int64_t)start;
        q.push_back(nxt);
      }
    }
    for (size_t head = 0; head < q.size(); head++) {
      const size_t cur = q[head];
      for (size_t nxt : adj[cur]) {
        if (nxt == start) {
          std::vector<size_t> cyc = {start};
          for (size_t at = cur; at != start; at = (size_t)parent[at]) cyc.push_back(at);
          cyc.push_back(start);
          std::reverse(cyc.begin(), cyc.end());
          return cyc;
        }
        if (parent[nxt] == -2) {
          parent[nxt] = (int64_t)cur;
          q.push_back(nxt);
        }
      }
    }
    return {};
  };

  // Memoized DAG DP for nodes whose transitive closure is bounded.
  std::vector<int8_t> dp_state(total_nodes, 0); // 0 unseen, 1 done
  std::vector<int64_t> dp_bytes(total_nodes, 0);
  std::vector<int64_t> dp_next(total_nodes, -1);

  std::function<int64_t(size_t)> solve_dag = [&](size_t u) -> int64_t {
    if (dp_state[u] == 1) return dp_bytes[u];
    const GraphNode &gn = gnodes[u];
    int64_t best_sub = -1;
    int64_t best_v = -1;
    for (size_t v : adj[u]) {
      const int64_t sub = solve_dag(v);
      // Skip 0-byte inlined synthetic C helpers as terminal steps unless they reach a real frame.
      if (gnodes[v].is_runtime_helper && !gnodes[v].in_su && sub == 0) continue;
      if (best_v == -1 || sub > best_sub || (sub == best_sub && node_less(v, (size_t)best_v))) {
        best_sub = sub;
        best_v = (int64_t)v;
      }
    }
    int64_t total = gn.self_bytes;
    if (gn.is_foreign) {
      const int64_t native_b = gn.proc && gn.proc->has_stack_bound ? gn.proc->stack_bound : 0;
      if (best_v != -1 && best_sub > native_b) {
        total = gn.foreign_wrapper_bytes + best_sub;
      } else {
        total = gn.foreign_wrapper_bytes + native_b;
        best_v = -1;
      }
    } else if (best_v != -1) {
      total = gn.self_bytes + best_sub;
    }
    dp_bytes[u] = total;
    dp_next[u] = best_v;
    dp_state[u] = 1;
    return total;
  };

  auto evaluate_root = [&](size_t root) -> StackRootResult {
    const GraphNode &rn = gnodes[root];
    StackRootResult res;
    res.proc = rn.proc;
    res.proc_name = rn.proc_name;
    res.instance_key = rn.instance_key;
    res.c_symbol = rn.c_symbol;
    res.file = rn.file;
    res.line = rn.line;
    res.has_declared_bound = rn.proc && rn.proc->has_stack_bound;
    res.declared_bound = res.has_declared_bound ? rn.proc->stack_bound : 0;
    res.self_bytes = rn.self_bytes;

    // Deterministic BFS from root.
    std::vector<int64_t> parent(total_nodes, -2);
    std::vector<size_t> dist(total_nodes, 0);
    std::vector<size_t> bfs;
    parent[root] = -1;
    bfs.push_back(root);
    for (size_t head = 0; head < bfs.size(); head++) {
      const size_t u = bfs[head];
      for (size_t v : adj[u]) {
        if (parent[v] == -2) {
          parent[v] = (int64_t)u;
          dist[v] = dist[u] + 1;
          bfs.push_back(v);
        }
      }
    }

    auto path_from_root = [&](size_t target) {
      std::vector<size_t> p;
      for (int64_t at = (int64_t)target; at != -1; at = parent[(size_t)at]) p.push_back((size_t)at);
      std::reverse(p.begin(), p.end());
      return p;
    };

    // 1. Check reachable cycles (shortest total witness chain, tie-breaking deterministically).
    std::vector<size_t> best_cycle_chain;
    size_t best_cycle_len = 0;
    size_t best_cycle_anchor = 0;
    for (size_t u : bfs) {
      std::vector<size_t> cyc = shortest_self_cycle(u);
      if (cyc.empty()) continue;
      const size_t cyc_edges = cyc.size() - 1;
      const size_t total_edges = dist[u] + cyc_edges;
      if (best_cycle_chain.empty() ||
          total_edges < best_cycle_chain.size() - 1 ||
          (total_edges == best_cycle_chain.size() - 1 &&
           (cyc_edges < best_cycle_len || (cyc_edges == best_cycle_len && node_less(u, best_cycle_anchor))))) {
        std::vector<size_t> prefix = path_from_root(u);
        prefix.insert(prefix.end(), cyc.begin() + 1, cyc.end());
        best_cycle_chain = std::move(prefix);
        best_cycle_len = cyc_edges;
        best_cycle_anchor = u;
      }
    }
    if (!best_cycle_chain.empty()) {
      res.status = "recursive";
      if (res.has_declared_bound && !rn.is_foreign) {
        res.has_within_bound = true;
        res.within_bound = false;
      }
      res.witness_chain = build_witness_steps(best_cycle_chain, false);
      std::string cyc_desc;
      for (size_t k = 0; k < res.witness_chain.size(); k++) {
        if (k) cyc_desc += " -> ";
        cyc_desc += res.witness_chain[k].proc;
      }
      res.unbounded_reason = "recursive call cycle: " + cyc_desc;
      return res;
    }

    // 2. Check reachable dynamic stack frames.
    for (size_t u : bfs) {
      if (!gnodes[u].is_dynamic) continue;
      res.status = "dynamic_frame";
      res.dynamic_target_name = gnodes[u].proc_name;
      if (res.has_declared_bound && !rn.is_foreign) {
        res.has_within_bound = true;
        res.within_bound = false;
      }
      res.witness_chain = build_witness_steps(path_from_root(u), false);
      res.unbounded_reason = "dynamic stack frame in '" + gnodes[u].proc_name + "' (" + gnodes[u].dyn_qualifier + ")";
      return res;
    }

    // 3. Check reachable #foreign declarations lacking #stack_bound(bytes).
    for (size_t u : bfs) {
      if (!gnodes[u].is_foreign || (gnodes[u].proc && gnodes[u].proc->has_stack_bound)) continue;
      res.status = "foreign_unbounded";
      res.unbounded_foreign_name = gnodes[u].proc_name;
      if (res.has_declared_bound && !rn.is_foreign) {
        res.has_within_bound = true;
        res.within_bound = false;
      }
      res.witness_chain = build_witness_steps(path_from_root(u), false);
      res.unbounded_reason = "reachable #foreign procedure '" + gnodes[u].proc_name + "' has no #stack_bound(bytes)";
      return res;
    }

    // 4. Acyclic and statically bounded: solve longest-path DAG DP!
    res.status = "bounded";
    res.has_max_total = true;
    res.max_total_bytes = solve_dag(root);
    std::vector<size_t> max_path;
    for (int64_t at = (int64_t)root; at != -1; at = dp_next[(size_t)at]) max_path.push_back((size_t)at);
    res.witness_chain = build_witness_steps(max_path, true);
    if (res.has_declared_bound) {
      res.has_within_bound = true;
      res.within_bound = rn.is_foreign ? true : (res.max_total_bytes <= res.declared_bound);
    }
    return res;
  };

  auto format_chain_bytes = [](const std::vector<StackWitnessStep> &steps) {
    std::string s;
    for (size_t i = 0; i < steps.size(); i++) {
      if (i) s += " -> ";
      s += steps[i].proc + " (" + std::to_string(steps[i].self_bytes) + " B)";
    }
    return s;
  };

  if (enforce_declared_bounds) {
    for (size_t b_idx : bound_roots) {
      const StackRootResult r = evaluate_root(b_idx);
      const ProcDecl *p = r.proc;
      if (r.status == "bounded" && r.max_total_bytes <= r.declared_bound) continue;
      out->bounds_ok = false;
      const std::string chain = format_chain_bytes(r.witness_chain);
      const Loc err_loc = p->stack_bound_loc.line > 0 ? p->stack_bound_loc : p->loc;
      if (r.status == "bounded") {
        error_at(file->src, err_loc, "E0949",
                 "stack bound of '" + r.proc_name + "' exceeded: " + chain + " = " +
                 std::to_string(r.max_total_bytes) + " B > " + std::to_string(r.declared_bound) + " B",
                 "reduce local stack allocations along the witness call chain, pass large aggregates by view ([] T), or raise #stack_bound");
      } else if (r.status == "recursive") {
        error_at(file->src, err_loc, "E0949",
                 "stack bound of '" + r.proc_name + "' (#stack_bound(" + std::to_string(r.declared_bound) +
                 ")) cannot be verified: recursive call cycle " + chain,
                 "replace direct or mutual recursion with a statically bounded loop");
      } else if (r.status == "foreign_unbounded") {
        error_at(file->src, err_loc, "E0949",
                 "stack bound of '" + r.proc_name + "' (#stack_bound(" + std::to_string(r.declared_bound) +
                 ")) cannot be verified: reaches unbounded #foreign procedure '" + r.unbounded_foreign_name +
                 "' without #stack_bound; witness call chain: " + chain,
                 "annotate #foreign declaration '" + r.unbounded_foreign_name + "' with #stack_bound(bytes)");
      } else {
        error_at(file->src, err_loc, "E0949",
                 "stack bound of '" + r.proc_name + "' (#stack_bound(" + std::to_string(r.declared_bound) +
                 ")) cannot be verified: dynamic stack frame in '" + r.dynamic_target_name +
                 "'; witness call chain: " + chain,
                 "replace dynamic stack allocations with fixed-size arrays or caller-owned scratch views");
      }
    }
    if (!out->bounds_ok) return false;

    if (file->has_parallel_for) {
      std::unordered_map<const ProcDecl *, size_t> proc_to_idx;
      for (size_t i = 0; i < all_procs.size(); i++) proc_to_idx[all_procs[i]] = i;
      for (size_t i = 0; i < all_procs.size(); i++) {
        const ProcDecl *p = all_procs[i];
        if (p->foreign || p->check_unit || !p->body) continue;
        int32_t pf_seq = 0;
        std::function<void(const Stmt *)> walk_pf = [&](const Stmt *st) {
          if (!st) return;
          if (st->kind == StmtKind::parallel_for) {
            const int32_t cur_seq = pf_seq++;
            if (st->has_stack_bound) {
              const std::string wsym = "coax_pf_worker_" + gnodes[i].c_symbol + "_" + std::to_string(cur_seq);
              const int64_t self_b = su_bytes(wsym);
              std::vector<std::pair<const ProcDecl *, Loc>> cs;
              (void)concurrency_detail::direct_stmt_effects(file, st->then_, c_opts.wrapping, &cs);
              int64_t max_callee_b = 0;
              std::string bad_reason;
              for (const auto &[q, cloc] : cs) {
                (void)cloc;
                auto pit = proc_to_idx.find(q);
                if (pit == proc_to_idx.end()) continue;
                StackRootResult qr = evaluate_root(pit->second);
                if (qr.status != "bounded") {
                  bad_reason = qr.status + " callee '" + to_std(q->name) + "'";
                  break;
                }
                if (qr.max_total_bytes > max_callee_b) max_callee_b = qr.max_total_bytes;
              }
              const Loc eloc = st->stack_bound_loc.line > 0 ? st->stack_bound_loc : st->loc;
              if (!bad_reason.empty()) {
                out->bounds_ok = false;
                error_at(file->src, eloc, "E0949",
                         "stack bound of parallel_for worker (#stack_bound(" + std::to_string(st->stack_bound) +
                             ")) cannot be verified: reaches " + bad_reason);
              } else if (self_b + max_callee_b > st->stack_bound) {
                out->bounds_ok = false;
                error_at(file->src, eloc, "E0949",
                         "stack bound of parallel_for worker exceeded: " + std::to_string(self_b + max_callee_b) +
                             " B > " + std::to_string(st->stack_bound) + " B");
              }
            }
          }
          for (const Stmt *ch : st->body) walk_pf(ch);
          walk_pf(st->then_);
          walk_pf(st->else_);
          for (const SwitchCase *arm : st->cases) walk_pf(arm->body);
        };
        walk_pf(p->body);
      }
      if (!out->bounds_ok) return false;
    }
  }

  out->roots.reserve(report_roots.size());
  for (size_t r_idx : report_roots) {
    out->roots.push_back(evaluate_root(r_idx));
  }
  return true;
}
} // namespace

static bool stack_bound_verify(const Source *, const File *file, const EmitOptions &opts) {
  if (!file->has_stack_bounds) return true;
  bool any_coax_bound = false;
  for (const ProcDecl *p : file->procs) {
    if (!p->foreign && !p->check_unit && p->has_stack_bound) { any_coax_bound = true; break; }
  }
  if (!any_coax_bound && file->has_parallel_for) any_coax_bound = true;
  if (!any_coax_bound) return true;
  StackAnalysisOutput analysis;
  const bool ok = analyze_stack_graph(file, opts, /*match_build_defaults=*/false, "", /*enforce_declared_bounds=*/true, &analysis);
  if (!ok && g_error_count > 0 && !g_json_errors) {
    fprintf(stderr, "%d error%s\n", g_error_count, g_error_count == 1 ? "" : "s");
  }
  return ok;
}

static bool stack_report(const Source *, const File *file, const EmitOptions &opts,
                         const std::string &selected, const std::string &compiler_sha, std::string *text) {
  StackAnalysisOutput analysis;
  if (!analyze_stack_graph(file, opts, /*match_build_defaults=*/true, selected, /*enforce_declared_bounds=*/true, &analysis)) {
    if (g_error_count > 0 && !g_json_errors) {
      fprintf(stderr, "%d error%s\n", g_error_count, g_error_count == 1 ? "" : "s");
    }
    return false;
  }

  size_t bounded_count = 0, recursive_count = 0, dynamic_count = 0, foreign_unbounded_count = 0, violated_count = 0;
  for (const StackRootResult &r : analysis.roots) {
    if (r.status == "bounded") bounded_count++;
    else if (r.status == "recursive") recursive_count++;
    else if (r.status == "dynamic_frame") dynamic_count++;
    else if (r.status == "foreign_unbounded") foreign_unbounded_count++;
    if (r.has_within_bound && !r.within_bound) violated_count++;
  }

  std::string out = "{\"schema\":\"coax.stack.v1\",\"compiler\":{\"version\":" + json_string(COAX_RELEASE_VERSION) +
                    ",\"sha256\":" + (compiler_sha.empty() ? std::string("null") : json_string(compiler_sha)) +
                    "},\"cc\":{\"command\":" + json_string(analysis.cc_meta.command) +
                    ",\"version\":" + json_string(analysis.cc_meta.version) +
                    ",\"profile\":" + json_string(analysis.profile_name) +
                    ",\"opt_flag\":" + json_string(analysis.opt_flag) +
                    "},\"target\":" + json_string(analysis.cc_meta.target) + ",\"roots\":[";
  for (size_t i = 0; i < analysis.roots.size(); i++) {
    const StackRootResult &r = analysis.roots[i];
    if (i) out += ",";
    out += "{\"proc\":" + json_string(r.proc_name) +
           ",\"instance_key\":" + json_string(r.instance_key) +
           ",\"c_symbol\":" + json_string(r.c_symbol) +
           ",\"file\":" + json_string(r.file) +
           ",\"line\":" + std::to_string(r.line) +
           ",\"declared_stack_bound\":" + (r.has_declared_bound ? std::to_string(r.declared_bound) : std::string("null")) +
           ",\"status\":" + json_string(r.status) +
           ",\"self_bytes\":" + std::to_string(r.self_bytes) +
           ",\"max_total_bytes\":" + (r.has_max_total ? std::to_string(r.max_total_bytes) : std::string("null")) +
           ",\"within_bound\":" + (r.has_within_bound ? std::string(r.within_bound ? "true" : "false") : std::string("null")) +
           ",\"unbounded_reason\":" + (r.unbounded_reason.empty() ? std::string("null") : json_string(r.unbounded_reason)) +
           ",\"witness_chain\":[";
    for (size_t k = 0; k < r.witness_chain.size(); k++) {
      const StackWitnessStep &w = r.witness_chain[k];
      if (k) out += ",";
      out += "{\"proc\":" + json_string(w.proc) +
             ",\"c_symbol\":" + json_string(w.c_symbol) +
             ",\"kind\":" + json_string(w.kind) +
             ",\"file\":" + json_string(w.file) +
             ",\"line\":" + std::to_string(w.line) +
             ",\"self_bytes\":" + std::to_string(w.self_bytes) +
             ",\"cumulative_bytes\":" + std::to_string(w.cumulative_bytes) + "}";
    }
    out += "]}";
  }
  out += "],\"summary\":{\"root_count\":" + std::to_string(analysis.roots.size()) +
         ",\"bounded_count\":" + std::to_string(bounded_count) +
         ",\"recursive_count\":" + std::to_string(recursive_count) +
         ",\"dynamic_frame_count\":" + std::to_string(dynamic_count) +
         ",\"foreign_unbounded_count\":" + std::to_string(foreign_unbounded_count) +
         ",\"violated_bound_count\":" + std::to_string(violated_count) + "}}\n";
  *text = std::move(out);
  return true;
}

#ifdef COAX_BOOTSTRAP_IMPORTER
bool sandbox_admit(const File *file, const EmitOptions &opts) {
  (void)file;
  (void)opts;
  return true;
}
std::string emit_c_sandbox_header(const File *file, const EmitOptions &opts,
                                  const std::string &stem, const std::string &compiler_sha) {
  (void)file;
  (void)opts;
  (void)stem;
  (void)compiler_sha;
  return {};
}
bool emit_sandbox_files(const Source *src, const File *file, const EmitOptions &opts,
                        const std::string &stem, const std::string &compiler_sha) {
  (void)src;
  (void)file;
  (void)opts;
  (void)stem;
  (void)compiler_sha;
  return false;
}
#else
namespace {
constexpr uint32_t kSyArchLinuxX64  = 1u;
constexpr uint32_t kSyArchLinuxA64  = 2u;
constexpr uint32_t kSyArchDarwinA64 = 3u;

constexpr uint32_t kSyCatFsRead     = 2u;
constexpr uint32_t kSyCatFsWrite    = 4u;
constexpr uint32_t kSyCatFsOpen     = 8u;
constexpr uint32_t kSyCatNet        = 16u;
constexpr uint32_t kSyCatProcess    = 32u;
constexpr uint32_t kSyCatMemoryExec = 128u;

uint32_t host_sandbox_arch() {
#if defined(__linux__) && defined(__x86_64__)
  return kSyArchLinuxX64;
#elif defined(__linux__) && defined(__aarch64__)
  return kSyArchLinuxA64;
#elif defined(__APPLE__) && defined(__aarch64__)
  return kSyArchDarwinA64;
#else
  return 0u;
#endif
}

std::string sy_str(coax_string s) {
  return s.data && s.count > 0 ? std::string(s.data, (size_t)s.count) : std::string();
}

struct SandboxClosure {
  std::vector<size_t> foreign_nodes;
  std::map<size_t, std::vector<std::string>> foreign_witness;
  std::vector<std::string> allowed_union;
  uint32_t cat_union = 0;
  bool ok = false;
};

SandboxClosure collect_sandbox_closure(const File *file, const EmitOptions &opts, EffectFacts *facts_out = nullptr) {
  SandboxClosure out;
  EffectFacts local_facts{file};
  EffectFacts &f = facts_out ? *facts_out : local_facts;
  f.collect();
  const size_t n = f.procedures.size();
  std::vector<coax_t_EF_Edge> edges;
  edges.reserve(f.edges.size());
  for (const auto &e : f.edges) edges.push_back({e.from, e.to});
  std::vector<coax_t_EF_Site> sites;
  sites.reserve(f.sites.size());
  for (const auto &s : f.sites) sites.push_back({s.procedure, s.kind});

  std::unordered_set<const ProcDecl *> check_procs;
  check_procs.reserve((size_t)file->checks.count * 2 + 8);
  for (const auto *c : file->checks) if (c->proc) check_procs.insert(c->proc);

  auto proc_unit = [&](const ProcDecl *p) -> std::string {
    const auto *u = source_unit_at(file->src, p->loc);
    return u ? u->canonical : std::string();
  };
  auto proc_less = [&](size_t a, size_t b) {
    const auto *pa = f.procedures[a], *pb = f.procedures[b];
    const std::string na = to_std(pa->name), nb = to_std(pb->name);
    if (na != nb) return na < nb;
    const std::string ka = to_std(pa->key), kb = to_std(pb->key);
    if (ka != kb) return ka < kb;
    const std::string ua = proc_unit(pa), ub = proc_unit(pb);
    if (ua != ub) return ua < ub;
    const auto la = source_point(file->src, pa->loc).loc, lb = source_point(file->src, pb->loc).loc;
    if (la.line != lb.line) return la.line < lb.line;
    if (la.col != lb.col) return la.col < lb.col;
    return a < b;
  };
  auto is_product_proc = [&](const ProcDecl *p) {
    return !p->foreign && !p->check_unit && !check_procs.count(p) && !f.transaction_roots.count(p);
  };

  std::vector<size_t> roots;
  for (size_t i = 0; i < n; i++) {
    const auto *p = f.procedures[i];
    if (!is_product_proc(p)) continue;
    if ((!opts.library && str_eq(p->name, "main")) || (p->root_source && (p->export_c || p->bpf_sec.count != 0)))
      roots.push_back(i);
  }
  if (roots.empty()) for (size_t i = 0; i < n; i++) if (is_product_proc(f.procedures[i]) && f.procedures[i]->root_source) roots.push_back(i);
  if (roots.empty()) for (size_t i = 0; i < n; i++) { const auto *p = f.procedures[i]; if (is_product_proc(p) && (p->export_c || p->bpf_sec.count != 0)) roots.push_back(i); }
  if (roots.empty()) for (size_t i = 0; i < n; i++) if (is_product_proc(f.procedures[i])) roots.push_back(i);
  std::sort(roots.begin(), roots.end(), proc_less);

  std::vector<int64_t> parent(n), via(n), queue(n), degree(n), witness(9);
  for (size_t root : roots) {
    auto r = EF_trace((int64_t)n, {edges.data(), (int64_t)edges.size()}, {sites.data(), (int64_t)sites.size()}, (int64_t)root,
                      {parent.data(), (int64_t)n}, {via.data(), (int64_t)n}, {queue.data(), (int64_t)n},
                      {degree.data(), (int64_t)n}, {witness.data(), 9}, opts.wrapping,
                      f.aliases(parent, via, queue, degree, witness));
    if (r.status) return out;
    for (size_t node = 0; node < n; node++) {
      if (parent[node] == -2 || !f.procedures[node]->foreign) continue;
      std::vector<int64_t> chain;
      for (int64_t at = (int64_t)node; at != -1; at = parent.at((size_t)at)) chain.push_back(at);
      std::reverse(chain.begin(), chain.end());
      std::vector<std::string> names;
      names.reserve(chain.size());
      for (int64_t at : chain) names.push_back(to_std(f.procedures[(size_t)at]->name));
      auto it = out.foreign_witness.find(node);
      if (it == out.foreign_witness.end() || std::make_pair(names.size(), names) < std::make_pair(it->second.size(), it->second))
        out.foreign_witness[node] = std::move(names);
    }
  }
  out.foreign_nodes.reserve(out.foreign_witness.size());
  for (const auto &[node, _] : out.foreign_witness) out.foreign_nodes.push_back(node);
  std::sort(out.foreign_nodes.begin(), out.foreign_nodes.end(), proc_less);

  std::set<std::string> union_set;
  for (size_t node : out.foreign_nodes) {
    const ProcDecl *p = f.procedures[node];
    for (const SyscallName &sn : p->syscall_names) {
      std::string s = to_std(sn.name);
      union_set.insert(s);
      out.cat_union |= SY_category({sn.name.data, sn.name.count});
    }
  }
  out.allowed_union.assign(union_set.begin(), union_set.end());
  out.ok = true;
  return out;
}

bool type_contains_linear_cap(Type t, std::set<Type> &seen) {
  if (!t || !seen.insert(t).second) return false;
  if (t->kind == TypeKind::struct_ && t->struct_decl) {
    if (t->struct_decl->linear) return true;
    for (const Field &f : t->struct_decl->fields) {
      if (type_contains_linear_cap(f.type, seen)) return true;
    }
    return false;
  }
  if (t->kind == TypeKind::array || t->kind == TypeKind::view || t->kind == TypeKind::optional)
    return type_contains_linear_cap(t->elem, seen);
  if (t->kind == TypeKind::result)
    return type_contains_linear_cap(t->elem, seen) || type_contains_linear_cap(t->sum_error, seen);
  if (t->kind == TypeKind::union_ && t->union_decl) {
    for (const UnionVariant &v : t->union_decl->variants) {
      if (type_contains_linear_cap(v.type, seen)) return true;
    }
  }
  return false;
}

bool proc_takes_cap_handle(const ProcDecl *p) {
  if (!p) return false;
  for (const Param &prm : p->params) {
    std::set<Type> seen;
    if (type_contains_linear_cap(prm.type, seen)) return true;
  }
  return false;
}

bool proc_returns_cap_handle(const ProcDecl *p) {
  if (!p) return false;
  std::set<Type> seen;
  return type_contains_linear_cap(p->ret, seen);
}

bool foreign_is_ambient_fs_or_net(const ProcDecl *p) {
  if (!p || !p->foreign || p->bpf_helper) return false;
  if (p->syscalls_present) {
    for (const SyscallName &sn : p->syscall_names) {
      const uint32_t cat = SY_category({sn.name.data, sn.name.count});
      if ((cat & (kSyCatFsRead | kSyCatFsWrite | kSyCatFsOpen | kSyCatNet)) != 0) return true;
    }
    return false;
  }
  for (const EffectName &en : p->effect_names) {
    if (str_eq(en.name, "io") || str_eq(en.name, "all")) return true;
  }
  return false;
}
} // namespace

bool sandbox_admit(const File *file, const EmitOptions &opts) {
  bool ok = true;
  uint32_t explicit_arch = 0u;
  if (!opts.sandbox_target.empty()) {
    explicit_arch = SY_arch_from_name({opts.sandbox_target.data(), (int64_t)opts.sandbox_target.size()});
    if (explicit_arch == 0u) {
      error_at(file->src, {1, 1, 0}, "E0718",
               "unknown sandbox target '" + opts.sandbox_target + "'; expected linux-x86_64, linux-aarch64, or darwin-arm64");
      return false;
    }
  }

  const bool strict_confinement = opts.lock_syscalls || !opts.emit_sandbox_dir.empty() || file->has_sandbox_strict;
  const uint32_t host_arch = host_sandbox_arch();

  auto check_proc_syscalls = [&](const ProcDecl *p) {
    if (!p->syscalls_present || p->origin) return;
    if (opts.quantity_device || opts.bpf || opts.freestanding) {
      error_at(file->src, p->syscalls_loc, "E0718",
               "#syscalls is only supported on host C11 #foreign declarations",
               "remove #syscalls on device, freestanding, or --bpf targets");
      ok = false;
      return;
    }
    if (!p->foreign) {
      error_at(file->src, p->syscalls_loc, "E0718",
               "#syscalls is only valid on #foreign declarations",
               "declare #syscalls(...) on #foreign boundaries");
      ok = false;
      return;
    }
    bool any_host_supported = p->syscall_names.count == 0;
    for (const SyscallName &sn : p->syscall_names) {
      const coax_string cs{sn.name.data, sn.name.count};
      if (!SY_known_any(cs)) {
        error_at(file->src, sn.loc, "E0718",
                 "unknown syscall '" + to_std(sn.name) + "' in #syscalls",
                 "use canonical syscall names from SY_TABLE (for example read, write, openat, mmap, socket)");
        ok = false;
        continue;
      }
      if (explicit_arch != 0u && SY_number(explicit_arch, cs) < 0) {
        error_at(file->src, sn.loc, "E0718",
                 "syscall '" + to_std(sn.name) + "' in #syscalls is not supported on target '" + opts.sandbox_target + "'",
                 "select a syscall present on " + opts.sandbox_target + " (for example epoll_pwait on linux-aarch64, pread or kqueue on darwin-arm64)");
        ok = false;
      }
      if (host_arch != 0u && SY_number(host_arch, cs) >= 0) any_host_supported = true;
    }
    if (ok && explicit_arch == 0u && strict_confinement && host_arch != 0u && !any_host_supported && p->syscall_names.count > 0) {
      const std::string hname = sy_str(SY_arch_name(host_arch));
      error_at(file->src, p->syscall_names[0].loc, "E0718",
               "syscall '" + to_std(p->syscall_names[0].name) + "' in #syscalls on '" + to_std(p->name) +
               "' is not supported on host target '" + hname + "'",
               "include the host platform's syscall equivalent or pass --sandbox-target <arch>");
      ok = false;
    }
  };

  for (const ProcDecl *p : file->generics) check_proc_syscalls(p);
  for (const ProcDecl *p : file->procs) check_proc_syscalls(p);
  if (!ok) return false;

  bool has_cap_module = false;
  int32_t cap_unit_idx = -1;
  for (size_t u = 0; u < file->src->units.size(); u++) {
    if (file->src->units[u]->module == "coax.sys.capabilities") {
      has_cap_module = true;
      cap_unit_idx = (int32_t)u;
      break;
    }
  }

  if (!strict_confinement && !has_cap_module) return true;

  EffectFacts facts{file};
  SandboxClosure closure = collect_sandbox_closure(file, opts, &facts);
  if (!closure.ok) {
    error_at(file->src, {1, 1, 0}, "E0717", "sandbox reachability graph exceeded inspection limits");
    return false;
  }

  if (strict_confinement) {
    for (size_t node : closure.foreign_nodes) {
      const ProcDecl *p = facts.procedures[node];
      if (p->bpf_helper || p->syscalls_present) continue;
      const auto &wpath = closure.foreign_witness.at(node);
      std::string chain;
      for (size_t k = 0; k < wpath.size(); k++) {
        if (k) chain += " -> ";
        chain += wpath[k];
      }
      error_at(file->src, p->loc, "E0717",
               "reachable #foreign declaration '" + to_std(p->name) + "' lacks a #syscalls(...) summary; call path: " + chain,
               "annotate '" + to_std(p->name) + "' with #syscalls(name, ...) or #syscalls() if it invokes no OS syscalls");
      ok = false;
    }
  }

  // E0719: capability-confinement enforcement against ambient FS/network authority.
  auto unit_is_boundary = [&](int32_t u) -> bool {
    if (file->src->units.empty()) return file->has_boundary;
    return u >= 0 && (size_t)u < file->unit_boundary.size() && file->unit_boundary[(size_t)u] != 0;
  };
  auto unit_loads_capabilities = [&](int32_t u) -> bool {
    if (!has_cap_module || u < 0 || (size_t)u >= file->src->units.size()) return false;
    if (u == 0) return true;
    const SourceUnit &su = *file->src->units[(size_t)u];
    for (int32_t target : su.loads) if (target == cap_unit_idx) return true;
    for (const auto &al : su.aliases) if (al.target == cap_unit_idx) return true;
    return false;
  };
  auto loc_is_confined = [&](Loc loc) -> bool {
    if (file->src->units.empty()) return !file->has_boundary && file->has_sandbox_strict;
    const int32_t u = source_unit_index(file->src, loc);
    if (u < 0 || unit_is_boundary(u)) return false;
    const SourceUnit &su = *file->src->units[(size_t)u];
    if (su.check_unit || su.module == "coax.sys.capabilities") return false;
    if ((size_t)u < file->unit_sandbox_strict.size() && file->unit_sandbox_strict[(size_t)u] != 0) return true;
    return unit_loads_capabilities(u);
  };

  bool any_confined_unit = file->src->units.empty() ? (!file->has_boundary && file->has_sandbox_strict) : false;
  for (size_t u = 0; !any_confined_unit && u < file->src->units.size(); u++) {
    if (!unit_is_boundary((int32_t)u) && !file->src->units[u]->check_unit && file->src->units[u]->module != "coax.sys.capabilities") {
      if (((size_t)u < file->unit_sandbox_strict.size() && file->unit_sandbox_strict[u] != 0) || unit_loads_capabilities((int32_t)u))
        any_confined_unit = true;
    }
  }

  if (any_confined_unit) {
    // 1. Refuse raw #foreign filesystem/network declarations directly inside a capability-confined unit.
    for (const ProcDecl *p : file->procs) {
      if (p->origin || !p->foreign || !loc_is_confined(p->loc)) continue;
      if (foreign_is_ambient_fs_or_net(p)) {
        error_at(file->src, p->loc, "E0719",
                 "ambient #foreign filesystem/network declaration '" + to_std(p->name) +
                 "' is not allowed in a capability-confined unit",
                 "declare raw #foreign syscalls inside a #boundary; unit and expose @linear capability handles (ReadOnlyFile, AppendOnlyFile, DirCap, BoundSocket)");
        ok = false;
      }
    }

    // 2. Compute which procedures transitively reach an ambient FS/net #foreign without crossing a capability-taking gate.
    const size_t n = facts.procedures.size();
    std::vector<std::vector<size_t>> adj(n);
    for (const auto &e : facts.edges) {
      if (e.from >= 0 && e.to >= 0 && (size_t)e.from < n && (size_t)e.to < n)
        adj[(size_t)e.from].push_back((size_t)e.to);
    }
    auto proc_reaches_ambient_io = [&](size_t start) -> bool {
      std::vector<uint8_t> vis(n, 0);
      std::vector<size_t> st{start};
      vis[start] = 1;
      while (!st.empty()) {
        const size_t cur = st.back();
        st.pop_back();
        const ProcDecl *cp = facts.procedures[cur];
        if (cp->foreign) {
          if (foreign_is_ambient_fs_or_net(cp)) return true;
          continue;
        }
        if (cur != start && proc_takes_cap_handle(cp)) continue;
        for (size_t nxt : adj[cur]) {
          if (!vis[nxt]) {
            vis[nxt] = 1;
            st.push_back(nxt);
          }
        }
      }
      return false;
    };

    std::unordered_set<const ProcDecl *> check_procs;
    for (const auto *c : file->checks) if (c->proc) check_procs.insert(c->proc);

    for (size_t ei = 0; ei < facts.edges.size(); ei++) {
      const auto &e = facts.edges[ei];
      if (e.from < 0 || e.to < 0 || (size_t)e.from >= n || (size_t)e.to >= n) continue;
      const ProcDecl *caller = facts.procedures[(size_t)e.from];
      const ProcDecl *callee = facts.procedures[(size_t)e.to];
      if (caller->check_unit || check_procs.count(caller) || !loc_is_confined(caller->loc)) continue;
      if (loc_is_confined(callee->loc)) continue; // Intra-confined calls are checked at the boundary call site.
      if (!proc_reaches_ambient_io((size_t)e.to)) continue;
      if (!callee->foreign && proc_takes_cap_handle(callee)) continue;
      const int32_t callee_u = source_unit_index(file->src, callee->loc);
      if (!callee->foreign && unit_is_boundary(callee_u) && str_eq(caller->name, "main") && proc_returns_cap_handle(callee))
        continue;
      error_at(file->src, facts.edge_locations[ei], "E0719",
               "ambient filesystem/network operation '" + to_std(callee->name) + "' in capability-confined procedure '" +
               to_std(caller->name) + "' requires a @linear capability handle",
               "pass a @linear capability handle (ReadOnlyFile, AppendOnlyFile, DirCap, BoundSocket, or SandboxTicket) or adopt initial handles in main via a #boundary; constructor");
      ok = false;
    }
  }

  return ok;
}

namespace {
struct BpfRawInsn {
  uint16_t code;
  uint8_t jt;
  uint8_t jf;
  uint32_t k;
};

enum class BpfJumpDest : uint8_t { literal, allow, deny };

struct BpfSymbolicInsn {
  uint16_t code = 0;
  uint8_t jt = 0;
  uint8_t jf = 0;
  uint32_t k = 0;
  BpfJumpDest t_dest = BpfJumpDest::literal;
  BpfJumpDest f_dest = BpfJumpDest::literal;
};

std::vector<BpfRawInsn> build_linux_seccomp_bpf(uint32_t arch, const std::set<std::string> &declared_syscalls,
                                                bool allow_fs_write, bool allow_net, bool allow_exec, uint32_t deny_ret) {
  constexpr uint16_t kLdWAbs = 0x20u; // BPF_LD | BPF_W | BPF_ABS
  constexpr uint16_t kJmpJeq = 0x15u; // BPF_JMP | BPF_JEQ | BPF_K
  constexpr uint16_t kJmpJset = 0x45u; // BPF_JMP | BPF_JSET | BPF_K
  constexpr uint16_t kRetK   = 0x06u; // BPF_RET | BPF_K
  constexpr uint32_t kRetKillProcess = 0x80000000u;
  constexpr uint32_t kRetAllow       = 0x7FFF0000u;

  const uint32_t audit_arch = SY_audit_arch(arch);
  std::vector<BpfSymbolicInsn> prog;

  // 1. Verify seccomp_data.arch (offset 4); always kill on ABI mismatch.
  prog.push_back({kLdWAbs, 0, 0, 4u});
  prog.push_back({kJmpJeq, 1, 0, audit_arch});
  prog.push_back({kRetK, 0, 0, kRetKillProcess});

  // 2. Load seccomp_data.nr (offset 0) into accumulator A.
  prog.push_back({kLdWAbs, 0, 0, 0u});

  std::set<int32_t> handled_nrs;
  auto nr_of = [&](const char *name) -> int32_t {
    return SY_number(arch, {name, (int64_t)strlen(name)});
  };

  // 3. When write/net capabilities are not declared in #foreign, restrict baseline write/writev to stdout (1) & stderr (2).
  if (!allow_fs_write && !allow_net) {
    for (const char *wname : {"write", "writev"}) {
      const int32_t wnr = nr_of(wname);
      if (wnr < 0 || declared_syscalls.count(wname)) continue;
      handled_nrs.insert(wnr);
      prog.push_back({kJmpJeq, 0, 5, (uint32_t)wnr});
      prog.push_back({kLdWAbs, 0, 0, 20u}); // args[0] hi32 == 0
      prog.push_back({kJmpJeq, 0, 0, 0u, BpfJumpDest::literal, BpfJumpDest::deny});
      prog.push_back({kLdWAbs, 0, 0, 16u}); // args[0] lo32 in {1, 2}
      prog.push_back({kJmpJeq, 0, 0, 1u, BpfJumpDest::allow, BpfJumpDest::literal});
      prog.push_back({kJmpJeq, 0, 0, 2u, BpfJumpDest::allow, BpfJumpDest::deny});
    }
  }

  // 4. Block O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND (0x643) on open/openat when FS_WRITE is unreachable
  //    (prevents /proc/self/mem write bypasses and read-only capability escalation).
  if (!allow_fs_write) {
    const int32_t nr_open = nr_of("open");
    if (nr_open >= 0 && declared_syscalls.count("open")) {
      handled_nrs.insert(nr_open);
      prog.push_back({kJmpJeq, 0, 2, (uint32_t)nr_open});
      prog.push_back({kLdWAbs, 0, 0, 24u}); // args[1] = flags
      prog.push_back({kJmpJset, 0, 0, 0x00000643u, BpfJumpDest::deny, BpfJumpDest::allow});
    }
    const int32_t nr_openat = nr_of("openat");
    if (nr_openat >= 0 && declared_syscalls.count("openat")) {
      handled_nrs.insert(nr_openat);
      prog.push_back({kJmpJeq, 0, 2, (uint32_t)nr_openat});
      prog.push_back({kLdWAbs, 0, 0, 32u}); // args[2] = flags
      prog.push_back({kJmpJset, 0, 0, 0x00000643u, BpfJumpDest::deny, BpfJumpDest::allow});
    }
  }

  // 5. Enforce W^X on mmap / mprotect: block PROT_EXEC (0x4) when process/exec capabilities are unreachable,
  //    and permit only anonymous (MAP_ANONYMOUS = 0x20) heap mappings when mmap is not explicitly in #syscalls.
  const int32_t nr_mmap = nr_of("mmap");
  if (nr_mmap >= 0) {
    handled_nrs.insert(nr_mmap);
    if (declared_syscalls.count("mmap")) {
      if (!allow_exec) {
        prog.push_back({kJmpJeq, 0, 2, (uint32_t)nr_mmap});
        prog.push_back({kLdWAbs, 0, 0, 32u}); // args[2] = prot
        prog.push_back({kJmpJset, 0, 0, 0x4u, BpfJumpDest::deny, BpfJumpDest::allow});
      } else {
        prog.push_back({kJmpJeq, 0, 0, (uint32_t)nr_mmap, BpfJumpDest::allow, BpfJumpDest::literal});
      }
    } else {
      prog.push_back({kJmpJeq, 0, 4, (uint32_t)nr_mmap});
      prog.push_back({kLdWAbs, 0, 0, 32u}); // args[2] = prot
      prog.push_back({kJmpJset, 0, 0, 0x4u, BpfJumpDest::deny, BpfJumpDest::literal});
      prog.push_back({kLdWAbs, 0, 0, 40u}); // args[3] = flags
      prog.push_back({kJmpJset, 0, 0, 0x20u, BpfJumpDest::allow, BpfJumpDest::deny});
    }
  }
  const int32_t nr_mprotect = nr_of("mprotect");
  if (nr_mprotect >= 0 && declared_syscalls.count("mprotect") && !allow_exec) {
    handled_nrs.insert(nr_mprotect);
    prog.push_back({kJmpJeq, 0, 2, (uint32_t)nr_mprotect});
    prog.push_back({kLdWAbs, 0, 0, 32u}); // args[2] = prot
    prog.push_back({kJmpJset, 0, 0, 0x4u, BpfJumpDest::deny, BpfJumpDest::allow});
  }

  // 6. Collect sorted deduplicated union of declared + baseline runtime syscalls for this Linux ABI.
  std::set<int32_t> plain_nrs;
  const int64_t total = SY_count();
  for (int64_t idx = 0; idx < total; idx++) {
    const coax_string nm = SY_name_at(idx);
    const std::string sname = sy_str(nm);
    if (sname.empty()) continue;
    if (SY_is_baseline_runtime(arch, nm) || declared_syscalls.count(sname)) {
      const int32_t sys_nr = SY_number(arch, nm);
      if (sys_nr >= 0 && !handled_nrs.count(sys_nr)) plain_nrs.insert(sys_nr);
    }
  }
  for (int32_t sys_nr : plain_nrs) {
    prog.push_back({kJmpJeq, 0, 0, (uint32_t)sys_nr, BpfJumpDest::allow, BpfJumpDest::literal});
  }

  const size_t deny_idx = prog.size();
  prog.push_back({kRetK, 0, 0, deny_ret});
  const size_t allow_idx = prog.size();
  prog.push_back({kRetK, 0, 0, kRetAllow});

  std::vector<BpfRawInsn> raw(prog.size());
  for (size_t i = 0; i < prog.size(); i++) {
    uint8_t jt = prog[i].jt;
    uint8_t jf = prog[i].jf;
    if (prog[i].t_dest == BpfJumpDest::allow) jt = (uint8_t)(allow_idx - (i + 1));
    else if (prog[i].t_dest == BpfJumpDest::deny) jt = (uint8_t)(deny_idx - (i + 1));
    if (prog[i].f_dest == BpfJumpDest::allow) jf = (uint8_t)(allow_idx - (i + 1));
    else if (prog[i].f_dest == BpfJumpDest::deny) jf = (uint8_t)(deny_idx - (i + 1));
    raw[i] = {prog[i].code, jt, jf, prog[i].k};
  }
  return raw;
}

std::string build_darwin_seatbelt_profile(const std::string &stem, const std::set<std::string> &declared_syscalls,
                                          uint32_t cat_union, const std::string &trust_sha) {
  const bool allow_fs_read  = (cat_union & (kSyCatFsRead | kSyCatFsOpen)) != 0 || declared_syscalls.count("mmap") != 0;
  const bool allow_fs_write = (cat_union & kSyCatFsWrite) != 0;
  const bool allow_gpu_io   = declared_syscalls.count("ioctl") != 0 || declared_syscalls.count("mmap") != 0;
  const bool allow_inbound  = declared_syscalls.count("accept") != 0 || declared_syscalls.count("accept4") != 0 ||
                              declared_syscalls.count("listen") != 0 || declared_syscalls.count("bind") != 0;
  const bool allow_connect  = declared_syscalls.count("connect") != 0;
  const bool allow_fork     = declared_syscalls.count("fork") != 0 || declared_syscalls.count("vfork") != 0;
  const bool allow_exec     = declared_syscalls.count("execve") != 0 || declared_syscalls.count("execveat") != 0 ||
                              declared_syscalls.count("posix_spawn") != 0;

  std::string sb;
  sb += ";; Generated by coax0 (--emit-sandbox) for '" + stem + "'. Do not edit.\n";
  sb += ";; coax.trust.v1 sha256: " + trust_sha + "\n";
  sb += "(version 1)\n";
  sb += "(deny default)\n";
  sb += "(allow signal (target self))\n";
  sb += "(allow process-info* (target self))\n";
  sb += "(allow sysctl-read)\n";
  sb += "(allow mach-lookup)\n";
  if (allow_gpu_io) {
    sb += "(allow iokit-open)\n";
    sb += "(allow iokit-get-properties)\n";
  }
  sb += "(allow file-read*\n";
  sb += "  (literal \"/\")\n";
  sb += "  (subpath \"/dev\")\n";
  sb += "  (subpath \"/System\")\n";
  sb += "  (subpath \"/usr/lib\")\n";
  sb += "  (subpath \"/usr/share\")\n";
  sb += "  (subpath \"/Library/Apple\")\n";
  sb += "  (subpath \"/Library/Preferences\")\n";
  sb += "  (subpath \"/private/var/db/timezone\"))\n";
  sb += "(allow file-write-data\n";
  sb += "  (literal \"/dev/null\")\n";
  sb += "  (literal \"/dev/dtracehelper\"))\n";
  sb += "(allow file-ioctl (literal \"/dev/dtracehelper\"))\n";
  sb += "(allow file-map-executable\n";
  sb += "  (subpath \"/System\")\n";
  sb += "  (subpath \"/usr/lib\")\n";
  sb += "  (subpath \"/Library/Apple\"))\n";
  sb += "(allow file-read-metadata)\n";
  sb += "(if (param \"EXEC_PATH\")\n";
  sb += "  (begin\n";
  sb += "    (allow process-exec (literal (param \"EXEC_PATH\")))\n";
  sb += "    (allow file-read* (literal (param \"EXEC_PATH\")))\n";
  sb += "    (allow file-map-executable (literal (param \"EXEC_PATH\")))))\n";
  if (allow_fs_read) {
    sb += "(if (param \"MODEL_DIR\")\n";
    sb += "  (allow file-read* (subpath (param \"MODEL_DIR\"))))\n";
    sb += "(if (param \"READ_DIR\")\n";
    sb += "  (allow file-read* (subpath (param \"READ_DIR\"))))\n";
  }
  if (allow_fs_write) {
    sb += "(if (param \"KERNEL_CACHE_DIR\")\n";
    sb += "  (begin\n";
    sb += "    (allow file-read* (subpath (param \"KERNEL_CACHE_DIR\")))\n";
    sb += "    (allow file-write* (subpath (param \"KERNEL_CACHE_DIR\")))))\n";
    sb += "(if (param \"WRITE_DIR\")\n";
    sb += "  (begin\n";
    sb += "    (allow file-read* (subpath (param \"WRITE_DIR\")))\n";
    sb += "    (allow file-write* (subpath (param \"WRITE_DIR\")))))\n";
  }
  if (allow_inbound) {
    sb += "(allow network-inbound (local ip \"localhost:*\"))\n";
  }
  if (allow_connect) {
    sb += "(if (param \"ALLOW_LOOPBACK_CONNECT\")\n";
    sb += "  (allow network-outbound (remote ip \"localhost:*\")))\n";
    sb += "(if (param \"ALLOW_REMOTE_NET\")\n";
    sb += "  (allow network-outbound))\n";
  }
  if (allow_fork) {
    sb += "(allow process-fork)\n";
  }
  if (allow_exec) {
    sb += "(if (param \"ALLOW_EXEC_DIR\")\n";
    sb += "  (allow process-exec (subpath (param \"ALLOW_EXEC_DIR\"))))\n";
  }
  return sb;
}

std::string format_bpf_array_c(const char *ident, const std::vector<BpfRawInsn> &insns) {
  char buf[128];
  std::string out = "static const struct coax_sock_filter " + std::string(ident) + "[" + std::to_string(insns.size()) + "] = {\n";
  for (size_t i = 0; i < insns.size(); i++) {
    snprintf(buf, sizeof buf, "  { 0x%04xu, %uu, %uu, 0x%08xu },\n",
             (unsigned)insns[i].code, (unsigned)insns[i].jt, (unsigned)insns[i].jf, (unsigned)insns[i].k);
    out += buf;
  }
  out += "};\n";
  return out;
}

std::string c_escaped_multiline(const std::string &s) {
  std::string out = "\"";
  for (unsigned char c : s) {
    if (c == '\\') out += "\\\\";
    else if (c == '"') out += "\\\"";
    else if (c == '\n') out += "\\n\"\n  \"";
    else if (c == '\r') out += "\\r";
    else if (c == '\t') out += "\\t";
    else out.push_back((char)c);
  }
  out += "\"";
  return out;
}

struct SandboxArtifacts {
  std::string json;
  std::string seccomp_h;
  std::string seatbelt_sb;
};

bool synthesize_sandbox_artifacts(const Source *src, const File *file, const EmitOptions &opts,
                                  const std::string &stem, const std::string &compiler_sha,
                                  SandboxArtifacts *out) {
  std::string trust_json;
  if (!trust_report(src, file, opts, "", compiler_sha, &trust_json)) return false;
  const std::string trust_sha = debug_source_hash(trust_json);

  SandboxClosure closure = collect_sandbox_closure(file, opts);
  if (!closure.ok) return false;

  const std::set<std::string> declared_set(closure.allowed_union.begin(), closure.allowed_union.end());
  const bool allow_fs_read  = (closure.cat_union & kSyCatFsRead) != 0;
  const bool allow_fs_write = (closure.cat_union & kSyCatFsWrite) != 0;
  const bool allow_fs_open  = (closure.cat_union & kSyCatFsOpen) != 0;
  const bool allow_net      = (closure.cat_union & kSyCatNet) != 0;
  const bool allow_process  = (closure.cat_union & kSyCatProcess) != 0;
  const bool allow_exec     = declared_set.count("execve") != 0 || declared_set.count("execveat") != 0 ||
                              declared_set.count("posix_spawn") != 0;

  out->seatbelt_sb = build_darwin_seatbelt_profile(stem, declared_set, closure.cat_union, trust_sha);

  // Build read-only syscall projection for runtime confinement when rw_count == 0
  // (omits SY_CAT_FS_WRITE-only syscalls while keeping write/writev on sockets when allow_net is true).
  std::set<std::string> declared_ro_set;
  for (const std::string &sname : declared_set) {
    const coax_string nm = {sname.c_str(), (int64_t)sname.size()};
    const uint32_t cat = SY_category(nm);
    if ((cat & kSyCatFsWrite) != 0) {
      const bool is_fs_write_only = (cat & ~kSyCatFsWrite) == 0;
      if (is_fs_write_only) {
        if (allow_net && (sname == "write" || sname == "writev")) {
          declared_ro_set.insert(sname);
        }
      } else if (allow_net) {
        declared_ro_set.insert(sname);
      }
      continue;
    }
    declared_ro_set.insert(sname);
  }

  constexpr uint32_t kRetKillProcess = 0x80000000u;
  constexpr uint32_t kRetErrnoEperm  = 0x00050001u; // SECCOMP_RET_ERRNO | EPERM(1)
  const auto x64_strict    = build_linux_seccomp_bpf(kSyArchLinuxX64, declared_set,    allow_fs_write, allow_net, allow_exec, kRetKillProcess);
  const auto x64_eperm     = build_linux_seccomp_bpf(kSyArchLinuxX64, declared_set,    allow_fs_write, allow_net, allow_exec, kRetErrnoEperm);
  const auto x64_strict_ro = build_linux_seccomp_bpf(kSyArchLinuxX64, declared_ro_set, false,          allow_net, allow_exec, kRetKillProcess);
  const auto x64_eperm_ro  = build_linux_seccomp_bpf(kSyArchLinuxX64, declared_ro_set, false,          allow_net, allow_exec, kRetErrnoEperm);
  const auto a64_strict    = build_linux_seccomp_bpf(kSyArchLinuxA64, declared_set,    allow_fs_write, allow_net, allow_exec, kRetKillProcess);
  const auto a64_eperm     = build_linux_seccomp_bpf(kSyArchLinuxA64, declared_set,    allow_fs_write, allow_net, allow_exec, kRetErrnoEperm);
  const auto a64_strict_ro = build_linux_seccomp_bpf(kSyArchLinuxA64, declared_ro_set, false,          allow_net, allow_exec, kRetKillProcess);
  const auto a64_eperm_ro  = build_linux_seccomp_bpf(kSyArchLinuxA64, declared_ro_set, false,          allow_net, allow_exec, kRetErrnoEperm);

  // Build deterministic <stem>.sandbox.json (coax.sandbox.v1)
  auto target_json = [&](uint32_t arch) {
    std::vector<std::string> base_names;
    std::vector<std::pair<std::string, int32_t>> eff;
    const int64_t total = SY_count();
    for (int64_t idx = 0; idx < total; idx++) {
      const coax_string nm = SY_name_at(idx);
      const std::string sname = sy_str(nm);
      if (sname.empty()) continue;
      const bool is_base = SY_is_baseline_runtime(arch, nm);
      if (is_base) base_names.push_back(sname);
      if (is_base || declared_set.count(sname)) {
        const int32_t nr = SY_number(arch, nm);
        if (nr >= 0) eff.emplace_back(sname, nr);
      }
    }
    std::sort(base_names.begin(), base_names.end());
    std::sort(eff.begin(), eff.end(), [](const auto &a, const auto &b) { return a.second != b.second ? a.second < b.second : a.first < b.first; });
    std::string tj = "{";
    if (arch != kSyArchDarwinA64) {
      tj += "\"mechanism\":\"landlock+seccomp-bpf\",\"audit_arch\":" + std::to_string(SY_audit_arch(arch)) + ",";
    } else {
      tj += "\"mechanism\":\"seatbelt\",";
    }
    tj += "\"baseline_syscalls\":[";
    for (size_t i = 0; i < base_names.size(); i++) tj += (i ? "," : "") + json_string(base_names[i]);
    tj += "],\"effective_syscalls\":[";
    for (size_t i = 0; i < eff.size(); i++) {
      tj += (i ? "," : "") + std::string("{\"name\":") + json_string(eff[i].first) + ",\"nr\":" + std::to_string(eff[i].second) + "}";
    }
    tj += "]}";
    return tj;
  };

  std::string js = "{\"schema\":\"coax.sandbox.v1\",\"binary\":" + json_string(stem) +
                   ",\"compiler\":{\"version\":" + json_string(COAX_RELEASE_VERSION) +
                   ",\"sha256\":" + (compiler_sha.empty() ? std::string("null") : json_string(compiler_sha)) +
                   "},\"trust_manifest_sha256\":" + json_string(trust_sha) +
                   ",\"foreign_count\":" + std::to_string(closure.foreign_nodes.size()) +
                   ",\"capabilities\":{\"fs_read\":" + (allow_fs_read ? "true" : "false") +
                   ",\"fs_write\":" + (allow_fs_write ? "true" : "false") +
                   ",\"fs_open\":" + (allow_fs_open ? "true" : "false") +
                   ",\"net\":" + (allow_net ? "true" : "false") +
                   ",\"process\":" + (allow_process ? "true" : "false") +
                   ",\"memory_exec\":" + (allow_exec ? "true" : "false") +
                   "},\"allowed_syscalls_union\":[";
  for (size_t i = 0; i < closure.allowed_union.size(); i++) js += (i ? "," : "") + json_string(closure.allowed_union[i]);
  js += "],\"targets\":{\"linux-x86_64\":" + target_json(kSyArchLinuxX64) +
        ",\"linux-aarch64\":" + target_json(kSyArchLinuxA64) +
        ",\"darwin-arm64\":" + target_json(kSyArchDarwinA64) +
        "},\"artifacts\":{\"seccomp_header\":" + json_string(stem + ".seccomp.h") +
        ",\"seatbelt_profile\":" + json_string(stem + ".sb") + "}}\n";
  out->json = std::move(js);

  // Build deterministic self-contained C11 confinement header <stem>.seccomp.h
  std::string h;
  h += "/* Generated by coax0 from coax.trust.v1 for '" + stem + "'. Do not edit. */\n";
  h += "#ifndef COAX_SANDBOX_GENERATED_H_\n";
  h += "#define COAX_SANDBOX_GENERATED_H_\n\n";
  h += "#include <stddef.h>\n";
  h += "#include <stdint.h>\n\n";
  h += "#define COAX_SANDBOX_STEM " + json_string(stem) + "\n";
  h += "#define COAX_SANDBOX_TRUST_MANIFEST_SHA256 \"" + trust_sha + "\"\n";
  h += "#define COAX_SANDBOX_FOREIGN_COUNT " + std::to_string(closure.foreign_nodes.size()) + "\n";
  h += "#define COAX_SANDBOX_ALLOW_FS_READ " + std::string(allow_fs_read ? "1" : "0") + "\n";
  h += "#define COAX_SANDBOX_ALLOW_FS_WRITE " + std::string(allow_fs_write ? "1" : "0") + "\n";
  h += "#define COAX_SANDBOX_ALLOW_FS_OPEN " + std::string(allow_fs_open ? "1" : "0") + "\n";
  h += "#define COAX_SANDBOX_ALLOW_NET " + std::string(allow_net ? "1" : "0") + "\n";
  h += "#define COAX_SANDBOX_ALLOW_PROCESS " + std::string(allow_process ? "1" : "0") + "\n";
  h += "#define COAX_SANDBOX_ALLOW_PROT_EXEC " + std::string(allow_exec ? "1" : "0") + "\n\n";
  h += "#define COAX_SANDBOX_MODE_STRICT 0\n";
  h += "#define COAX_SANDBOX_MODE_TRAP_EPERM 1\n\n";
  h += "typedef struct coax_sandbox_config {\n";
  h += "  int mode;\n";
  h += "  const char *model_dir;\n";
  h += "  const char *kernel_cache_dir;\n";
  h += "  const int *ro_dir_fds;\n";
  h += "  size_t num_ro_dir_fds;\n";
  h += "  const int *rw_dir_fds;\n";
  h += "  size_t num_rw_dir_fds;\n";
  h += "} coax_sandbox_config;\n\n";
  h += "static inline const char *coax_sandbox_trust_sha256(void) {\n";
  h += "  return COAX_SANDBOX_TRUST_MANIFEST_SHA256;\n";
  h += "}\n\n";

  h += "#if defined(__linux__)\n";
  h += "#ifndef _GNU_SOURCE\n#define _GNU_SOURCE 1\n#endif\n";
  h += "#include <errno.h>\n";
  h += "#include <fcntl.h>\n";
  h += "#include <stdlib.h>\n";
  h += "#include <string.h>\n";
  h += "#if !defined(__has_include) || __has_include(<sys/prctl.h>)\n";
  h += "#include <sys/prctl.h>\n";
  h += "#else\n";
  h += "extern int prctl(int, ...);\n";
  h += "#endif\n";
  h += "#include <sys/stat.h>\n";
  h += "#include <sys/syscall.h>\n";
  h += "#include <unistd.h>\n\n";
  h += "#ifndef PR_SET_NO_NEW_PRIVS\n#define PR_SET_NO_NEW_PRIVS 38\n#endif\n";
  h += "#ifndef SECCOMP_SET_MODE_FILTER\n#define SECCOMP_SET_MODE_FILTER 1\n#endif\n";
  h += "#ifndef SECCOMP_FILTER_FLAG_TSYNC\n#define SECCOMP_FILTER_FLAG_TSYNC 1\n#endif\n";
  h += "#ifndef O_PATH\n#define O_PATH 010000000\n#endif\n";
  h += "#ifndef O_CLOEXEC\n#define O_CLOEXEC 02000000\n#endif\n";
  h += "#ifndef F_OK\n#define F_OK 0\n#endif\n";
  h += "#ifndef COAX_SYSCALL_FN\n";
  h += "extern long syscall(long, ...);\n";
  h += "#define COAX_SYSCALL_FN syscall\n";
  h += "#endif\n";
  h += "#ifndef COAX_PRCTL_FN\n";
  h += "#define COAX_PRCTL_FN prctl\n";
  h += "#endif\n\n";
  h += "struct coax_sock_filter { uint16_t code; uint8_t jt; uint8_t jf; uint32_t k; };\n";
  h += "struct coax_sock_fprog { unsigned short len; const struct coax_sock_filter *filter; };\n\n";
  h += "#if defined(__x86_64__)\n";
  h += "#define COAX_SYS_SECCOMP 317\n";
  h += "#define COAX_SYS_LANDLOCK_CREATE_RULESET 444\n";
  h += "#define COAX_SYS_LANDLOCK_ADD_RULE 445\n";
  h += "#define COAX_SYS_LANDLOCK_RESTRICT_SELF 446\n";
  h += format_bpf_array_c("coax_seccomp_filter_strict_", x64_strict);
  h += format_bpf_array_c("coax_seccomp_filter_eperm_", x64_eperm);
  h += format_bpf_array_c("coax_seccomp_filter_strict_ro_", x64_strict_ro);
  h += format_bpf_array_c("coax_seccomp_filter_eperm_ro_", x64_eperm_ro);
  h += "#elif defined(__aarch64__)\n";
  h += "#define COAX_SYS_SECCOMP 277\n";
  h += "#define COAX_SYS_LANDLOCK_CREATE_RULESET 444\n";
  h += "#define COAX_SYS_LANDLOCK_ADD_RULE 445\n";
  h += "#define COAX_SYS_LANDLOCK_RESTRICT_SELF 446\n";
  h += format_bpf_array_c("coax_seccomp_filter_strict_", a64_strict);
  h += format_bpf_array_c("coax_seccomp_filter_eperm_", a64_eperm);
  h += format_bpf_array_c("coax_seccomp_filter_strict_ro_", a64_strict_ro);
  h += format_bpf_array_c("coax_seccomp_filter_eperm_ro_", a64_eperm_ro);
  h += "#else\n#error \"coax seccomp-bpf header supports linux-x86_64 and linux-aarch64\"\n#endif\n\n";

  h += "struct coax_landlock_ruleset_attr { uint64_t handled_access_fs; uint64_t handled_access_net; };\n";
  h += "struct coax_landlock_path_beneath_attr { uint64_t allowed_access; int32_t parent_fd; } __attribute__((packed));\n";
  h += "#define COAX_LANDLOCK_CREATE_RULESET_VERSION (1U << 0)\n";
  h += "#define COAX_LANDLOCK_RULE_PATH_BENEATH 1\n";
  h += "#define COAX_LANDLOCK_ACCESS_FS_EXECUTE     (1ULL << 0)\n";
  h += "#define COAX_LANDLOCK_ACCESS_FS_WRITE_FILE  (1ULL << 1)\n";
  h += "#define COAX_LANDLOCK_ACCESS_FS_READ_FILE   (1ULL << 2)\n";
  h += "#define COAX_LANDLOCK_ACCESS_FS_READ_DIR    (1ULL << 3)\n";
  h += "#define COAX_LANDLOCK_ACCESS_FS_REMOVE_DIR  (1ULL << 4)\n";
  h += "#define COAX_LANDLOCK_ACCESS_FS_REMOVE_FILE (1ULL << 5)\n";
  h += "#define COAX_LANDLOCK_ACCESS_FS_MAKE_CHAR   (1ULL << 6)\n";
  h += "#define COAX_LANDLOCK_ACCESS_FS_MAKE_DIR    (1ULL << 7)\n";
  h += "#define COAX_LANDLOCK_ACCESS_FS_MAKE_REG    (1ULL << 8)\n";
  h += "#define COAX_LANDLOCK_ACCESS_FS_MAKE_SOCK   (1ULL << 9)\n";
  h += "#define COAX_LANDLOCK_ACCESS_FS_MAKE_FIFO   (1ULL << 10)\n";
  h += "#define COAX_LANDLOCK_ACCESS_FS_MAKE_BLOCK  (1ULL << 11)\n";
  h += "#define COAX_LANDLOCK_ACCESS_FS_MAKE_SYM    (1ULL << 12)\n";
  h += "#define COAX_LANDLOCK_ACCESS_FS_REFER       (1ULL << 13)\n";
  h += "#define COAX_LANDLOCK_ACCESS_FS_TRUNCATE    (1ULL << 14)\n";
  h += "#define COAX_LANDLOCK_ACCESS_FS_READ_ONLY   (COAX_LANDLOCK_ACCESS_FS_READ_FILE | COAX_LANDLOCK_ACCESS_FS_READ_DIR)\n";
  h += "#define COAX_LANDLOCK_ACCESS_FS_EXEC_READ   (COAX_LANDLOCK_ACCESS_FS_EXECUTE | COAX_LANDLOCK_ACCESS_FS_READ_ONLY)\n";
  h += "#define COAX_LANDLOCK_ACCESS_FS_READ_WRITE  (COAX_LANDLOCK_ACCESS_FS_WRITE_FILE | COAX_LANDLOCK_ACCESS_FS_READ_FILE | COAX_LANDLOCK_ACCESS_FS_READ_DIR | COAX_LANDLOCK_ACCESS_FS_REMOVE_DIR | COAX_LANDLOCK_ACCESS_FS_REMOVE_FILE | COAX_LANDLOCK_ACCESS_FS_MAKE_DIR | COAX_LANDLOCK_ACCESS_FS_MAKE_REG | COAX_LANDLOCK_ACCESS_FS_MAKE_SYM | COAX_LANDLOCK_ACCESS_FS_REFER | COAX_LANDLOCK_ACCESS_FS_TRUNCATE)\n";
  h += "#define COAX_LANDLOCK_ACCESS_FS_REG_FILE_MASK (COAX_LANDLOCK_ACCESS_FS_EXECUTE | COAX_LANDLOCK_ACCESS_FS_WRITE_FILE | COAX_LANDLOCK_ACCESS_FS_READ_FILE | COAX_LANDLOCK_ACCESS_FS_TRUNCATE)\n";
  h += "#define COAX_LANDLOCK_ABI_V1_MASK ((1ULL << 13) - 1ULL)\n";
  h += "#define COAX_LANDLOCK_ABI_V2_MASK ((1ULL << 14) - 1ULL)\n";
  h += "#define COAX_LANDLOCK_ABI_V3_MASK ((1ULL << 15) - 1ULL)\n\n";

  h += "static int coax_sandbox_landlock_active_ = 0;\n\n";
  h += "static inline int coax_landlock_add_fd_rule_(int rfd, int fd, uint64_t dir_rights, uint64_t handled) {\n";
  h += "  struct stat st;\n";
  h += "  if (fstat(fd, &st) != 0) return -1;\n";
  h += "  uint64_t rights = dir_rights;\n";
  h += "  if (!S_ISDIR(st.st_mode)) rights &= COAX_LANDLOCK_ACCESS_FS_REG_FILE_MASK;\n";
  h += "  struct coax_landlock_path_beneath_attr pb = { rights & handled, fd };\n";
  h += "  if (pb.allowed_access == 0) return 0;\n";
  h += "  return COAX_SYSCALL_FN(COAX_SYS_LANDLOCK_ADD_RULE, rfd, COAX_LANDLOCK_RULE_PATH_BENEATH, &pb, 0) == 0 ? 0 : -1;\n";
  h += "}\n\n";
  h += "static inline int coax_landlock_confine_fds_ex(const int *exec_ro_fds, size_t n_exec_ro, const int *ro_fds, size_t n_ro, const int *rw_fds, size_t n_rw) {\n";
  h += "  if ((n_exec_ro > 0 && !exec_ro_fds) || (n_ro > 0 && !ro_fds) || (n_rw > 0 && !rw_fds)) { errno = EINVAL; return -1; }\n";
  h += "  if (!COAX_SANDBOX_ALLOW_FS_WRITE && n_rw > 0) { errno = EPERM; return -1; }\n";
  h += "  long abi = COAX_SYSCALL_FN(COAX_SYS_LANDLOCK_CREATE_RULESET, NULL, 0, COAX_LANDLOCK_CREATE_RULESET_VERSION);\n";
  h += "  if (abi < 0) {\n";
  h += "    if (errno == ENOSYS || errno == EOPNOTSUPP) return 0;\n";
  h += "    return -1;\n";
  h += "  }\n";
  h += "  uint64_t handled = abi >= 3 ? COAX_LANDLOCK_ABI_V3_MASK : (abi == 2 ? COAX_LANDLOCK_ABI_V2_MASK : COAX_LANDLOCK_ABI_V1_MASK);\n";
  h += "  struct coax_landlock_ruleset_attr rattr = { handled, 0 };\n";
  h += "  /* Pass sizeof(uint64_t) (8 bytes) so kernels ABI v1..v3 without handled_access_net accept the ruleset. */\n";
  h += "  int rfd = (int)COAX_SYSCALL_FN(COAX_SYS_LANDLOCK_CREATE_RULESET, &rattr, sizeof(uint64_t), 0);\n";
  h += "  if (rfd < 0) return -1;\n";
  h += "  for (size_t i = 0; i < n_exec_ro; i++) {\n";
  h += "    if (exec_ro_fds[i] < 0) continue;\n";
  h += "    if (coax_landlock_add_fd_rule_(rfd, exec_ro_fds[i], COAX_LANDLOCK_ACCESS_FS_EXEC_READ, handled) != 0) { int e = errno; close(rfd); errno = e; return -1; }\n";
  h += "  }\n";
  h += "  for (size_t i = 0; i < n_ro; i++) {\n";
  h += "    if (ro_fds[i] < 0) continue;\n";
  h += "    if (coax_landlock_add_fd_rule_(rfd, ro_fds[i], COAX_LANDLOCK_ACCESS_FS_READ_ONLY, handled) != 0) { int e = errno; close(rfd); errno = e; return -1; }\n";
  h += "  }\n";
  h += "  for (size_t i = 0; i < n_rw; i++) {\n";
  h += "    if (rw_fds[i] < 0) continue;\n";
  h += "    if (coax_landlock_add_fd_rule_(rfd, rw_fds[i], COAX_LANDLOCK_ACCESS_FS_READ_WRITE, handled) != 0) { int e = errno; close(rfd); errno = e; return -1; }\n";
  h += "  }\n";
  h += "  if (COAX_PRCTL_FN(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) { int e = errno; close(rfd); errno = e; return -1; }\n";
  h += "  if (COAX_SYSCALL_FN(COAX_SYS_LANDLOCK_RESTRICT_SELF, rfd, 0) != 0) { int e = errno; close(rfd); errno = e; return -1; }\n";
  h += "  close(rfd);\n";
  h += "  coax_sandbox_landlock_active_ = 1;\n";
  h += "  return 0;\n";
  h += "}\n\n";
  h += "static inline int coax_landlock_confine_fds(const int *ro_fds, size_t n_ro, const int *rw_fds, size_t n_rw) {\n";
  h += "  return coax_landlock_confine_fds_ex(NULL, 0, ro_fds, n_ro, rw_fds, n_rw);\n";
  h += "}\n\n";

  h += "static inline int coax_landlock_path_forbidden_(const char *p) {\n";
  h += "  return p && (strstr(p, \"/proc/self/mem\") != NULL || strstr(p, \"/proc/thread-self/mem\") != NULL);\n";
  h += "}\n\n";
  h += "static inline int coax_landlock_is_sys_exec_dir_(const char *p) {\n";
  h += "  if (!p) return 0;\n";
  h += "  return strcmp(p, \"/usr\") == 0 || strncmp(p, \"/usr/\", 5) == 0 ||\n";
  h += "         strcmp(p, \"/lib\") == 0 || strncmp(p, \"/lib/\", 5) == 0 ||\n";
  h += "         strcmp(p, \"/lib64\") == 0 || strncmp(p, \"/lib64/\", 7) == 0;\n";
  h += "}\n\n";

  h += "static inline int coax_landlock_confine_paths(const char *const *ro_paths, size_t n_ro, const char *const *rw_paths, size_t n_rw) {\n";
  h += "  int fds_exec_ro[16]; int fds_ro[32]; int fds_rw[16];\n";
  h += "  if (n_ro > 32 || n_rw > 16) { errno = E2BIG; return -1; }\n";
  h += "  size_t opened_exec_ro = 0, opened_ro = 0, opened_rw = 0;\n";
  h += "  int rc = -1;\n";
  h += "  for (size_t i = 0; i < n_ro; i++) {\n";
  h += "    if (!ro_paths || !ro_paths[i] || !*ro_paths[i]) continue;\n";
  h += "    if (coax_landlock_path_forbidden_(ro_paths[i])) { errno = EPERM; goto cleanup; }\n";
  h += "    int fd = open(ro_paths[i], O_PATH | O_CLOEXEC);\n";
  h += "    if (fd < 0) goto cleanup;\n";
  h += "    if (coax_landlock_is_sys_exec_dir_(ro_paths[i])) {\n";
  h += "      if (opened_exec_ro >= 16) { close(fd); errno = E2BIG; goto cleanup; }\n";
  h += "      fds_exec_ro[opened_exec_ro++] = fd;\n";
  h += "    } else {\n";
  h += "      fds_ro[opened_ro++] = fd;\n";
  h += "    }\n";
  h += "  }\n";
  h += "  for (size_t i = 0; i < n_rw; i++) {\n";
  h += "    if (!rw_paths || !rw_paths[i] || !*rw_paths[i]) continue;\n";
  h += "    if (coax_landlock_path_forbidden_(rw_paths[i])) { errno = EPERM; goto cleanup; }\n";
  h += "    int fd = open(rw_paths[i], O_PATH | O_CLOEXEC);\n";
  h += "    if (fd < 0) goto cleanup;\n";
  h += "    fds_rw[opened_rw++] = fd;\n";
  h += "  }\n";
  h += "  rc = coax_landlock_confine_fds_ex(fds_exec_ro, opened_exec_ro, fds_ro, opened_ro, fds_rw, opened_rw);\n";
  h += "cleanup: {\n";
  h += "    int saved = errno;\n";
  h += "    for (size_t i = 0; i < opened_exec_ro; i++) close(fds_exec_ro[i]);\n";
  h += "    for (size_t i = 0; i < opened_ro; i++) close(fds_ro[i]);\n";
  h += "    for (size_t i = 0; i < opened_rw; i++) close(fds_rw[i]);\n";
  h += "    errno = saved;\n";
  h += "  }\n";
  h += "  return rc;\n";
  h += "}\n\n";

  h += "static inline int coax_seccomp_enter_with_rw(int mode, int allow_rw) {\n";
  h += "  if (COAX_PRCTL_FN(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;\n";
  h += "  const int use_rw = (allow_rw != 0) && (COAX_SANDBOX_ALLOW_FS_WRITE != 0);\n";
  h += "  const struct coax_sock_filter *flt = NULL;\n";
  h += "  unsigned short flt_len = 0;\n";
  h += "  if (use_rw) {\n";
  h += "    if (mode == COAX_SANDBOX_MODE_TRAP_EPERM) {\n";
  h += "      flt = coax_seccomp_filter_eperm_;\n";
  h += "      flt_len = (unsigned short)(sizeof(coax_seccomp_filter_eperm_) / sizeof(coax_seccomp_filter_eperm_[0]));\n";
  h += "    } else {\n";
  h += "      flt = coax_seccomp_filter_strict_;\n";
  h += "      flt_len = (unsigned short)(sizeof(coax_seccomp_filter_strict_) / sizeof(coax_seccomp_filter_strict_[0]));\n";
  h += "    }\n";
  h += "  } else {\n";
  h += "    if (mode == COAX_SANDBOX_MODE_TRAP_EPERM) {\n";
  h += "      flt = coax_seccomp_filter_eperm_ro_;\n";
  h += "      flt_len = (unsigned short)(sizeof(coax_seccomp_filter_eperm_ro_) / sizeof(coax_seccomp_filter_eperm_ro_[0]));\n";
  h += "    } else {\n";
  h += "      flt = coax_seccomp_filter_strict_ro_;\n";
  h += "      flt_len = (unsigned short)(sizeof(coax_seccomp_filter_strict_ro_) / sizeof(coax_seccomp_filter_strict_ro_[0]));\n";
  h += "    }\n";
  h += "  }\n";
  h += "  const struct coax_sock_fprog prog = { flt_len, flt };\n";
  h += "  if (COAX_SYSCALL_FN(COAX_SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog) != 0) return -1;\n";
  h += "  return 0;\n";
  h += "}\n\n";
  h += "static inline int coax_seccomp_enter_ro(int mode) {\n";
  h += "  return coax_seccomp_enter_with_rw(mode, 0);\n";
  h += "}\n\n";
  h += "static inline int coax_seccomp_enter(int mode) {\n";
  h += "  return coax_seccomp_enter_with_rw(mode, COAX_SANDBOX_ALLOW_FS_WRITE);\n";
  h += "}\n\n";

  h += "static inline int coax_sandbox_enter_with_config(const coax_sandbox_config *cfg) {\n";
  h += "  int mode = cfg ? cfg->mode : COAX_SANDBOX_MODE_STRICT;\n";
  h += "  size_t active_rw = 0;\n";
  h += "  if (cfg && (cfg->num_ro_dir_fds > 0 || cfg->num_rw_dir_fds > 0)) {\n";
  h += "    if (cfg->rw_dir_fds) {\n";
  h += "      for (size_t i = 0; i < cfg->num_rw_dir_fds; i++) {\n";
  h += "        if (cfg->rw_dir_fds[i] >= 0) active_rw++;\n";
  h += "      }\n";
  h += "    }\n";
  h += "    if (coax_landlock_confine_fds(cfg->ro_dir_fds, cfg->num_ro_dir_fds, cfg->rw_dir_fds, cfg->num_rw_dir_fds) != 0) return -1;\n";
  h += "  } else if (cfg && ((cfg->model_dir && *cfg->model_dir) || (cfg->kernel_cache_dir && *cfg->kernel_cache_dir))) {\n";
  h += "    const char *ro[5] = { \"/usr\", \"/lib\", \"/lib64\", \"/proc/self/statm\", cfg->model_dir };\n";
  h += "    size_t n_ro = 0; const char *ro_valid[6];\n";
  h += "    for (size_t i = 0; i < 5; i++) if (ro[i] && *ro[i] && access(ro[i], F_OK) == 0) ro_valid[n_ro++] = ro[i];\n";
  h += "    if (access(\"/proc/self/fdinfo\", F_OK) == 0) ro_valid[n_ro++] = \"/proc/self/fdinfo\";\n";
  h += "    const char *rw[1] = { cfg->kernel_cache_dir };\n";
  h += "    size_t n_rw = (COAX_SANDBOX_ALLOW_FS_WRITE && cfg->kernel_cache_dir && *cfg->kernel_cache_dir && access(cfg->kernel_cache_dir, F_OK) == 0) ? 1 : 0;\n";
  h += "    active_rw = n_rw;\n";
  h += "    if (coax_landlock_confine_paths(ro_valid, n_ro, rw, n_rw) != 0) return -1;\n";
  h += "  }\n";
  h += "  return coax_seccomp_enter_with_rw(mode, active_rw > 0 ? 1 : 0);\n";
  h += "}\n\n";

  h += "static inline const char *coax_sandbox_mechanism(void) {\n";
  h += "  return coax_sandbox_landlock_active_ ? \"landlock+seccomp-bpf\" : \"seccomp-bpf\";\n";
  h += "}\n\n";

  h += "#elif defined(__APPLE__)\n";
  h += "#include <errno.h>\n";
  h += "#include <limits.h>\n";
  h += "#include <stdlib.h>\n";
  h += "#include <string.h>\n\n";
  h += "extern int sandbox_init_with_parameters(const char *profile, uint64_t flags, const char *const parameters[], char **errorbuf);\n";
  h += "extern void sandbox_free_error(char *errorbuf);\n\n";
  h += "static const char COAX_SANDBOX_SEATBELT_PROFILE[] =\n  " + c_escaped_multiline(out->seatbelt_sb) + ";\n\n";
  h += "static inline int coax_sandbox_enter_with_config(const coax_sandbox_config *cfg) {\n";
  h += "  char model_real[PATH_MAX];\n";
  h += "  char cache_real[PATH_MAX];\n";
  h += "  const char *params[5];\n";
  h += "  size_t idx = 0;\n";
  h += "  if (cfg && cfg->model_dir && *cfg->model_dir) {\n";
  h += "    const char *resolved = realpath(cfg->model_dir, model_real);\n";
  h += "    params[idx++] = \"MODEL_DIR\";\n";
  h += "    params[idx++] = resolved ? resolved : cfg->model_dir;\n";
  h += "  }\n";
  h += "  if (cfg && cfg->kernel_cache_dir && *cfg->kernel_cache_dir) {\n";
  h += "    if (!COAX_SANDBOX_ALLOW_FS_WRITE) { errno = EPERM; return -1; }\n";
  h += "    const char *resolved = realpath(cfg->kernel_cache_dir, cache_real);\n";
  h += "    params[idx++] = \"KERNEL_CACHE_DIR\";\n";
  h += "    params[idx++] = resolved ? resolved : cfg->kernel_cache_dir;\n";
  h += "  }\n";
  h += "  params[idx] = NULL;\n";
  h += "  char *err = NULL;\n";
  h += "  int rc = sandbox_init_with_parameters(COAX_SANDBOX_SEATBELT_PROFILE, 0, params, &err);\n";
  h += "  if (rc != 0) {\n";
  h += "    if (err) sandbox_free_error(err);\n";
  h += "    errno = EPERM;\n";
  h += "    return -1;\n";
  h += "  }\n";
  h += "  return 0;\n";
  h += "}\n\n";
  h += "static inline const char *coax_sandbox_mechanism(void) {\n";
  h += "  return \"seatbelt\";\n";
  h += "}\n";
  h += "#else\n";
  h += "#include <errno.h>\n";
  h += "static inline int coax_sandbox_enter_with_config(const coax_sandbox_config *cfg) { (void)cfg; errno = ENOSYS; return -1; }\n";
  h += "static inline const char *coax_sandbox_mechanism(void) { return \"unsupported\"; }\n";
  h += "#endif\n\n";

  h += "static inline int coax_sandbox_enter_params(const char *model_dir, const char *kernel_cache_dir, int mode) {\n";
  h += "  coax_sandbox_config cfg = { mode, model_dir, kernel_cache_dir, NULL, 0, NULL, 0 };\n";
  h += "  return coax_sandbox_enter_with_config(&cfg);\n";
  h += "}\n\n";
  h += "static inline int coax_sandbox_enter(void) {\n";
  h += "  int mode = COAX_SANDBOX_MODE_STRICT;\n";
  h += "#if defined(__linux__) || defined(__APPLE__)\n";
  h += "  const char *env_mode = getenv(\"COAX_SANDBOX_MODE\");\n";
  h += "  if (env_mode && (strcmp(env_mode, \"eperm\") == 0 || strcmp(env_mode, \"trap\") == 0)) mode = COAX_SANDBOX_MODE_TRAP_EPERM;\n";
  h += "  const char *env_model = getenv(\"COAX_SANDBOX_MODEL_DIR\");\n";
  h += "  const char *env_cache = getenv(\"COAX_SANDBOX_KERNEL_CACHE_DIR\");\n";
  h += "  return coax_sandbox_enter_params(env_model, env_cache, mode);\n";
  h += "#else\n";
  h += "  return coax_sandbox_enter_params(NULL, NULL, mode);\n";
  h += "#endif\n";
  h += "}\n\n";
  h += "#endif /* COAX_SANDBOX_GENERATED_H_ */\n";
  out->seccomp_h = std::move(h);
  return true;
}
} // namespace

std::string emit_c_sandbox_header(const File *file, const EmitOptions &opts,
                                  const std::string &stem, const std::string &compiler_sha) {
  SandboxArtifacts art;
  if (!synthesize_sandbox_artifacts(file->src, file, opts, stem, compiler_sha, &art)) return {};
  return art.seccomp_h;
}

bool emit_sandbox_files(const Source *src, const File *file, const EmitOptions &opts,
                        const std::string &stem, const std::string &compiler_sha) {
  if (opts.emit_sandbox_dir.empty()) return true;
  SandboxArtifacts art;
  if (!synthesize_sandbox_artifacts(src, file, opts, stem, compiler_sha, &art)) return false;

  std::error_code ec;
  std::filesystem::create_directories(opts.emit_sandbox_dir, ec);
  if (ec) {
    fprintf(stderr, "coax: cannot create sandbox output directory '%s': %s\n",
            opts.emit_sandbox_dir.c_str(), ec.message().c_str());
    return false;
  }
  const std::filesystem::path dir(opts.emit_sandbox_dir);
  auto write_atomic = [&](const std::filesystem::path &dst, const std::string &bytes) -> bool {
    std::ofstream f(dst, std::ios::binary | std::ios::trunc);
    if (!f) {
      fprintf(stderr, "coax: cannot write '%s'\n", dst.string().c_str());
      return false;
    }
    f.write(bytes.data(), (std::streamsize)bytes.size());
    f.close();
    if (!f) {
      fprintf(stderr, "coax: error writing '%s'\n", dst.string().c_str());
      return false;
    }
    return true;
  };
  return write_atomic(dir / (stem + ".sandbox.json"), art.json) &&
         write_atomic(dir / (stem + ".seccomp.h"), art.seccomp_h) &&
         write_atomic(dir / (stem + ".sb"), art.seatbelt_sb);
}
#endif
} // namespace coax
