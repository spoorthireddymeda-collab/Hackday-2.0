import streamlit as st

st.title("My First Hackathon App")

st.write("Welcome to our project!")

name = st.text_input("Enter your name")

if st.button("Submit"):
    st.success("Welcome " + name)