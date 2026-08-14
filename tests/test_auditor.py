from auditor import audit_s3, audit_mfa_iam

class S3:
    def list_buckets(self): return {'Buckets':[{'Name':'public-demo'}]}
    def get_public_access_block(self,Bucket): return {'PublicAccessBlockConfiguration':{'BlockPublicAcls':False,'IgnorePublicAcls':True,'BlockPublicPolicy':True,'RestrictPublicBuckets':True}}

class P: 
    def paginate(self): return [{'Users':[{'UserName':'alice'}]}]
class IAM:
    def get_paginator(self,name): return P()
    def list_mfa_devices(self,UserName): return {'MFADevices':[]}

def test_s3(): assert audit_s3(S3())[0]['rule']=='AWS-S3-001'
def test_mfa(): assert audit_mfa_iam(IAM())[0]['rule']=='AWS-IAM-001'
