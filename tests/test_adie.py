"""Offline regression tests. No cloud calls are permitted."""
import argparse, datetime as dt, importlib.util, json, os, re, subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch, MagicMock
ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/"skills/adie/scripts/adie.py"
spec=importlib.util.spec_from_file_location("adie",SCRIPT)
adie=importlib.util.module_from_spec(spec); spec.loader.exec_module(adie)
CFG={"name":"demo","account_id":"123456789012","profile":"sandbox","region":"ap-south-1","repository":"example/demo","environment":"development","mode":"new","currency":"USD","monthly_limit":30,"state_bucket":""}
IDENT={"account_id":CFG["account_id"],"profile":CFG["profile"],"region":CFG["region"],"arn":"arn:aws:sts::123456789012:assumed-role/demo/test"}
def args(**kwargs):
    base=dict(estimate=10,priced_on=adie.now().date().isoformat(),source="https://calculator.aws/",assumptions="Illustrative monthly sandbox usage only",pattern="static")
    return argparse.Namespace(**(base|kwargs))
class TestADIE(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name); self.p=adie.Project(self.root)
        self.build=self.root/"public"; self.build.mkdir(); (self.build/"index.html").write_text("<h1>test</h1>",encoding="utf-8")
        self.p.dir.mkdir(); self.p.save("project.json",CFG)
    def planned(self):
        plan=adie.plan_object(CFG,adie.inspect(self.root),args())
        self.p.save("plan.json",plan)
        return plan
    def review(self,kind):
        plan=self.planned()
        r={"kind":kind,"identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),"cost":plan["cost"]}
        self.p.save(kind+"-review.json",r)
        self.p.save(kind+"-approval.json",{"review":adie.fingerprint(r),"approved_at":adie.now().isoformat(),"nonce":"test"})
        return r
    def test_static_detected(self): self.assertIn("HTML",adie.inspect(self.root)["frameworks"])
    def test_mern_detected(self):
        info=adie.inspect(ROOT/"examples/mern")
        self.assertTrue({"React","Express","Vite"}<=set(info["frameworks"])); self.assertIn("MongoDB",info["database_hints"])
    def test_next_fastapi_detected(self):
        info=adie.inspect(ROOT/"examples/next-fastapi")
        self.assertTrue({"Next.js","FastAPI"}<=set(info["frameworks"])); self.assertIn("PostgreSQL",info["database_hints"])
    def test_env_names_only(self):
        (self.root/".env").write_text("SECRET=do-not-read",encoding="utf-8"); (self.root/".env.example").write_text("DEMO=placeholder",encoding="utf-8")
        info=adie.inspect(self.root); self.assertEqual(info["example_env_names"],["DEMO"]); self.assertNotIn("placeholder",str(info))
    def test_bad_account(self):
        with self.assertRaises(adie.Refusal): adie.validate_config(CFG|{"account_id":"wrong"})
    def test_no_budget(self):
        with self.assertRaises(adie.Refusal): adie.validate_config(CFG|{"monthly_limit":0})
    def test_over_budget(self):
        with self.assertRaises(adie.Refusal): adie.plan_object(CFG,adie.inspect(self.root),args(estimate=31))
    def test_stale_price(self):
        stale=(adie.now().date()-dt.timedelta(days=31)).isoformat()
        with self.assertRaises(adie.Refusal): adie.plan_object(CFG,adie.inspect(self.root),args(priced_on=stale))
    def test_existing_static_refused(self):
        with self.assertRaises(adie.Refusal): adie.plan_object(CFG|{"mode":"existing"},adie.inspect(self.root),args())
    def test_nonstatic_refused(self):
        with self.assertRaises(adie.Refusal): adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args())
    def test_guided_fullstack(self):
        plan=adie.plan_object(CFG,adie.inspect(ROOT/"examples/mern"),args(pattern="guided"))
        self.assertEqual(plan["pattern"],"guided"); self.assertIn("ECS",plan["recommendations"][0])
    @patch.object(adie,"aws")
    def test_account_mismatch(self, aws):
        aws.return_value={"Account":"999999999999","Arn":"arn:aws:iam::999999999999:user/test"}
        with self.assertRaisesRegex(adie.Refusal,"MISMATCH"): adie.identity(CFG)
    @patch.object(adie,"aws")
    def test_root_refused(self, aws):
        aws.return_value={"Account":CFG["account_id"],"Arn":"arn:aws:iam::123456789012:root"}
        with self.assertRaises(adie.Refusal): adie.identity(CFG)
    def test_env_overrides_removed(self):
        with patch.dict(os.environ,{"AWS_ACCESS_KEY_ID":"dummy","AWS_ENDPOINT_URL":"https://invalid","TF_CLI_ARGS":"-destroy"}):
            env=adie.clean_env(CFG)
            self.assertNotIn("AWS_ACCESS_KEY_ID",env); self.assertNotIn("AWS_ENDPOINT_URL",env); self.assertNotIn("TF_CLI_ARGS",env)
            self.assertEqual(env["AWS_PROFILE"],CFG["profile"])
    def test_manifest(self):
        self.assertIn("index.html",adie.manifest(self.build))
        (self.build/"index.html").write_text("changed"); self.assertNotEqual(adie.manifest(self.build)["index.html"]["sha256"],adie.digest(b"<h1>test</h1>"))
    def test_manifest_hidden(self):
        (self.build/".env").write_text("A=B")
        with self.assertRaises(adie.Refusal): adie.manifest(self.build)
    def test_manifest_private_key(self):
        (self.build/"secret.js").write_text("-----BEGIN PRIVATE KEY-----")
        with self.assertRaises(adie.Refusal): adie.manifest(self.build)
    def test_manifest_no_root(self):
        with self.assertRaises(adie.Refusal): adie.artifact_path(self.p,".")
    def test_manifest_symlink(self):
        try: (self.build/"link").symlink_to(self.build/"index.html")
        except OSError: self.skipTest("Symlink unavailable on this OS")
        with self.assertRaises(adie.Refusal): adie.manifest(self.build)
    def test_manifest_wrong_dir(self):
        with self.assertRaises(adie.Refusal): adie.artifact_path(self.p,"..")
    def test_prepare_static(self):
        self.planned(); result=adie.prepare_static(self.p,CFG,False)
        self.assertEqual(result["bucket"],"adie-123456789012-demo-development")
        self.assertIn("main.tf",adie.verify_tf_inputs(self.p,CFG))
    def test_static_no_overwrite(self):
        self.planned(); adie.prepare_static(self.p,CFG,False)
        with self.assertRaises(adie.Refusal): adie.prepare_static(self.p,CFG,False)
    def test_production_needs_remote(self):
        c=CFG|{"environment":"production"}
        self.p.save("plan.json",adie.plan_object(c,adie.inspect(self.root),args()))
        with self.assertRaisesRegex(adie.Refusal,"remote state"): adie.prepare_static(self.p,c,False)
    def test_modified_template_refused(self):
        self.planned(); adie.prepare_static(self.p,CFG,False); (self.p.tf/"main.tf").write_text("unapproved")
        with self.assertRaises(adie.Refusal): adie.verify_tf_inputs(self.p,CFG)
    def test_unknown_tf_file_refused(self):
        self.planned(); adie.prepare_static(self.p,CFG,False); (self.p.tf/"evil.tf").write_text("unapproved")
        with self.assertRaises(adie.Refusal): adie.verify_tf_inputs(self.p,CFG)
    def test_create_allowed(self):
        doc={"resource_changes":[{"mode":"managed","type":"aws_s3_bucket","address":"aws_s3_bucket.site","change":{"actions":["create"]}}]}
        self.assertEqual(adie.check_changes(doc),["aws_s3_bucket.site"])
    def test_delete_refused(self):
        doc={"resource_changes":[{"mode":"managed","type":"aws_s3_bucket","address":"aws_s3_bucket.site","change":{"actions":["delete","create"]}}]}
        with self.assertRaises(adie.Refusal): adie.check_changes(doc)
    def test_unapproved_type_refused(self):
        doc={"resource_changes":[{"mode":"managed","type":"aws_iam_user","address":"aws_iam_user.bad","change":{"actions":["create"]}}]}
        with self.assertRaises(adie.Refusal): adie.check_changes(doc)
    @patch.object(adie,"identity",return_value=IDENT)
    def test_review_matches(self, _):
        r=self.review("infra")
        self.assertEqual(adie.checked_review(self.p,CFG,"infra"),r)
        adie.consume(self.p,"infra")
        with self.assertRaises(adie.Refusal): adie.checked_review(self.p,CFG,"infra")
    @patch.object(adie,"identity",return_value=IDENT)
    def test_changed_review_refused(self, _):
        r=self.review("infra"); self.p.save("infra-review.json",r|{"extra":"different"})
        with self.assertRaisesRegex(adie.Refusal,"Approval does not match"): adie.checked_review(self.p,CFG,"infra")
    @patch.object(adie,"identity",return_value=IDENT)
    def test_changed_config_refused(self, _):
        self.review("infra")
        with self.assertRaises(adie.Refusal): adie.checked_review(self.p,CFG|{"monthly_limit":20},"infra")
    @patch.object(adie,"identity",return_value=IDENT)
    def test_expired_approval(self, _):
        r=self.review("release"); self.p.save("release-approval.json",{"review":adie.fingerprint(r),"approved_at":(adie.now()-dt.timedelta(hours=2)).isoformat()})
        with self.assertRaisesRegex(adie.Refusal,"expired"): adie.checked_review(self.p,CFG,"release")
    @patch.object(adie,"identity",return_value=IDENT)
    def test_noninteractive_approval_refused(self, _):
        self.review("infra")
        with patch.object(sys.stdin,"isatty",return_value=False):
            with self.assertRaisesRegex(adie.Refusal,"interactive"): adie.approve(self.p,CFG,"infra")
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"aws")
    def test_changed_artifact_no_mutation(self, aws, inventory, _):
        inv={"bucket":"b","distribution_id":"D1111","domain":"test.cloudfront.net","config":adie.fingerprint(CFG)}
        inventory.return_value=inv; r=self.review("release")
        r.update(inventory=adie.fingerprint(inv),artifact="public",files=adie.manifest(self.build))
        self.p.save("release-review.json",r); self.p.save("release-approval.json",{"review":adie.fingerprint(r),"approved_at":adie.now().isoformat()})
        (self.build/"index.html").write_text("changed")
        with self.assertRaisesRegex(adie.Refusal,"Artifact changed"): adie.deploy(self.p,CFG)
        aws.assert_not_called()
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    @patch.object(adie,"aws")
    @patch.object(adie.urllib.request,"urlopen")
    def test_mock_static_publish(self, urlopen, aws, inventory, _):
        inv={"bucket":"b","distribution_id":"D1111","domain":"test.cloudfront.net","config":adie.fingerprint(CFG)}
        inventory.return_value=inv; (self.build/"app.js").write_text("1")
        r=self.review("release"); r.update(inventory=adie.fingerprint(inv),artifact="public",files=adie.manifest(self.build))
        self.p.save("release-review.json",r); self.p.save("release-approval.json",{"review":adie.fingerprint(r),"approved_at":adie.now().isoformat()})
        def fake(c,*cmd,**kw):
            if cmd[:2]==("cloudfront","create-invalidation"): return {"Invalidation":{"Id":"INV"}}
            return {}
        aws.side_effect=fake
        response=urlopen.return_value.__enter__.return_value
        response.status=200; response.geturl.return_value="https://test.cloudfront.net/"; response.read.return_value=(self.build/"index.html").read_bytes()
        self.assertIn("HTTPS index",adie.deploy(self.p,CFG)["verified"])
        calls=[m.args for m in aws.call_args_list]
        keys=[x[x.index("--key")+1] for x in calls if x[1:3]==("s3api","put-object")]
        self.assertEqual(keys,["app.js","index.html"]); self.assertFalse(self.p.p("release-approval.json").exists())
    def test_guided_no_cloud_mutation(self):
        with patch.object(adie,"aws") as mock:
            self.assertEqual(adie.main(["--project",str(self.root),"destroy"]),0); mock.assert_not_called()
    def test_installer_project_scope(self):
        cli=[sys.executable,str(ROOT/"install/install.py"),"--scope","project","--project",str(self.root)]
        subprocess.run(cli,check=True,capture_output=True)
        for agent in (".claude",".agents"):
            self.assertTrue((self.root/agent/"skills/adie/SKILL.md").is_file())
        self.assertNotEqual(subprocess.run(cli,capture_output=True).returncode,0)
        subprocess.run(cli+["--uninstall"],check=True,capture_output=True)
        self.assertFalse((self.root/".claude/skills/adie").exists())
    def test_lock_blocks_concurrent_operation(self):
        with self.p.lock():
            with self.assertRaisesRegex(adie.Refusal,"Another operation"):
                with self.p.lock(): pass
        self.assertFalse((self.p.dir/"operation.lock").exists())
    @patch.object(adie,"run")
    def test_github_repo_matches(self, runner):
        runner.side_effect=["git@github.com:example/demo.git",json.dumps({"nameWithOwner":"example/demo","visibility":"PRIVATE","defaultBranchRef":{"name":"main"},"viewerPermission":"WRITE"})]
        self.assertTrue(adie.github_check(self.p,CFG)["origin_matches"])
    @patch.object(adie,"run")
    def test_github_repo_mismatch(self, runner):
        runner.return_value="https://github.com/someone/other.git"
        with self.assertRaisesRegex(adie.Refusal,"origin"):
            adie.github_check(self.p,CFG)
        self.assertEqual(runner.call_count,1)
    @patch.object(adie,"github_check",return_value={"default_branch":"main"})
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"verify_inventory")
    def test_workflow_template(self, inv, _1, _2):
        inv.return_value={"bucket":"adie-123456789012-demo-development","distribution_id":"D1111","domain":"test.cloudfront.net"}
        result=adie.github_template(self.p,CFG,argparse.Namespace(role="arn:aws:iam::123456789012:role/Deploy",artifact="public"))
        wf=Path(result["review_only"]).read_text()
        self.assertNotIn("@DOMAIN@",wf); self.assertNotIn("@ACCOUNT@",wf); self.assertIn("workflow_dispatch",wf); self.assertIn("test.cloudfront.net",wf)
        self.assertNotIn("--delete",wf); self.assertFalse((self.root/".github").exists())
    @patch.object(adie,"identity",return_value=IDENT)
    @patch.object(adie,"tf_run")
    @patch.object(adie,"verify_inventory")
    def test_mock_infra_provision(self, inv, tf, _):
        plan=self.planned(); adie.prepare_static(self.p,CFG,False)
        binary=self.p.tf/"approved.tfplan"; binary.write_bytes(b"mock-binary-plan")
        doc={"resource_changes":[{"mode":"managed","type":"aws_s3_bucket","address":"aws_s3_bucket.site","change":{"actions":["create"]}}]}
        review={"kind":"infra","identity":IDENT,"config":adie.fingerprint(CFG),"architecture":adie.fingerprint(plan),"files":adie.verify_tf_inputs(self.p,CFG),"plan_file_sha256":adie.filehash(binary),"changes":["aws_s3_bucket.site"],"cost":plan["cost"]}
        self.p.save("infra-review.json",review); self.p.save("infra-approval.json",{"review":adie.fingerprint(review),"approved_at":adie.now().isoformat()})
        tf.side_effect=[json.dumps(doc),"",json.dumps({"bucket":{"value":"b"},"distribution_id":{"value":"D1111"},"domain":{"value":"test.cloudfront.net"}})]
        result=adie.provision(self.p,CFG)
        self.assertEqual(result["distribution_id"],"D1111")
        self.assertEqual(tf.call_args_list[1].args[2:5],("apply","-input=false","-no-color"))
        self.assertFalse(self.p.p("infra-approval.json").exists())
    def test_remote_backend_config(self):
        cfg=CFG|{"environment":"production","state_bucket":"example-state-bucket"}
        self.p.save("plan.json",adie.plan_object(cfg,adie.inspect(self.root),args()))
        adie.prepare_static(self.p,cfg,False)
        self.assertIn("use_lockfile = true",(self.p.tf/"backend.tf").read_text())
        self.assertIn("backend.tf",adie.verify_tf_inputs(self.p,cfg))
    @patch.object(adie,"aws")
    def test_remote_state_missing_block_refused(self, mock):
        mock.return_value={"PublicAccessBlockConfiguration":{}}
        with self.assertRaisesRegex(adie.Refusal,"public access"):
            adie.verify_state_bucket(CFG|{"state_bucket":"example-state"})
    def test_skill_references_and_frontmatter(self):
        s=(ROOT/"skills/adie/SKILL.md").read_text()
        self.assertTrue(s.startswith("---\nname: adie\ndescription: "))
        for link in re.findall(r"\]\((references/[^)]+)\)",s):
            self.assertTrue((ROOT/"skills/adie"/link).is_file(),link)
    def test_json_assets(self):
        for p in (ROOT/"skills/adie/assets").rglob("*.json"): json.loads(p.read_text())
if __name__=="__main__": unittest.main()
