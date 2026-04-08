import re
import tkinter as tk
from tkinter import messagebox
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
import matplotlib.pyplot as matp
from reportlab.platypus import SimpleDocTemplate, Paragraph, Image
from reportlab.lib.styles import getSampleStyleSheet
import imaplib
import email

data= pd.read_csv("Phishing Email Dataset.csv")

texts= data.iloc[:,0]
labels= data.iloc[:,1]
labels= labels.map(lambda x:1 if str(x).lower() in ['phishing','spam','1'] else 0)

txt= texts.astype(str).str.lower()
txt= texts.str.replace(r'http\\S+','',regex=True)
txt= texts.str.replace(r'[^a-zA-Z]','',regex=True)

vect= TfidfVectorizer()
x= vect.fit_transform(txt)

xtrain, xtest, ytrain, ytest = train_test_split(x, labels, test_size=0.2)

model= MultinomialNB()
model.fit(xtrain, ytrain)

pred= model.predict(xtest)
acc= accuracy_score(ytest, pred)
print("Model Accuracy: ",acc)

keywords= ['urgent', 'verify', 'password', 'bank', 'click']
def rulescore(txt):
    return sum(w in txt.lower() for w in keywords)

def urlscore(txt):
    url= re.findall(r'https?://\\S+', txt)
    s=0

    for i in url:
        if re.match(r'https[s]?://\\d+\\.\\d+\\.\\d+\\.\\d+', i):
            s += 2
        if 'bit.ly' in i or 'tinyurl' in i:
            s += 1
    return s

def detectphish(txt):
    xtest= vect.transform([txt])
    mlpred= model.predict(xtest)[0]

    rscore= rulescore(txt)
    uscore= urlscore(txt)

    totalscore= 0.5*mlpred + 0.3*rscore + 0.2*uscore
    prob= min(totalscore,1)*100
    #prob= totalscore*100
    return prob

def fetchemail():
    try:
        mail= imaplib.IMAP4_SSL("imap.gmail.com")
        mail.login(euser.get(),epass.get())
        mail.select("inbox")

        _, data = mail.search(None, "ALL")
        mailid= data[0].split()
        latest= mailid[-10:]
        elist.delete(0, tk.END)

        for i in latest:
            _, msgdata = mail.fetch(i, "(RFC822)")
            msg= email.message_from_bytes(msgdata[0][1])

            sub= str(msg["subject"])
            body= ""

            if msg.is_multipart():
                for p in msg.walk():
                    if p.get_content_type() == "text/plain":
                        body= p.get_payload(decode=True).decode(errors='ignore')
            else:
                body= msg.get_payload(decode=True).decode(errors='ignore')
            fulltxt= sub + " " + body
            elist.insert(tk.END, fulltxt[:100])
            storedemails.append(fulltxt)
        mail.logout()
    except Exception as e:
        messagebox.showerror("Error", str(e))

def analyseselected():
    idx= elist.curselection()[0]
    txt= storedemails[idx]
    prob= detectphish(txt)
    resultl.config(text= f"Phishing Probability: {prob:.2f}%")
    generatepdf(prob)

    if prob>50:
        messagebox.showwarning("Alert", "Likely a Phishing Email")
    else:
        messagebox.showinfo("Safe", "Email is Safe")

def generatepdf(prob):
    doc= SimpleDocTemplate("phishingReport.pdf")
    styles= getSampleStyleSheet()

    matp.figure()
    matp.bar(["Phishing", "Safe"], [prob, 100-prob])
    matp.title("Phishing Probability Graph")
    matp.savefig("graph.png")
    matp.close()

    cont= []
    cont.append(Paragraph(f"Phishing Probability: {prob:.2f}%", styles['Title']))
    cont.append(Paragraph(f"Model Accuracy: {acc:.2f}", styles['Normal']))
    cont.append(Image("graph.png"))
    doc.build(cont)

storedemails= []
eroot= tk.Tk()
eroot.geometry("650x450")
eroot.title("Real-Time Email Phishing Detector")

tk.Label(eroot, text="Email: ").pack()
euser= tk.Entry(eroot, width=50)
euser.pack()

tk.Label(eroot, text="App Password: ").pack()
epass= tk.Entry(eroot, show="*", width=50)
epass.pack()

fetchbtn= tk.Button(eroot, text="Fetch Emails", command=fetchemail)
fetchbtn.pack()

elist= tk.Listbox(eroot, width=80)
elist.pack()

analysebtn= tk.Button(eroot, text="Analyse Selected Email", command=analyseselected)
analysebtn.pack()

resultl= tk.Label(eroot, text="Result will appear here")
resultl.pack()

eroot.mainloop()
