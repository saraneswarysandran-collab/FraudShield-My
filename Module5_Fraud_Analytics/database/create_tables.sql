--
-- PostgreSQL database dump
--

\restrict 4hBh4hwq8m9fbePl8KWktcBwDp2Gy8e3CKy4wP1q08h8zRFuBL7vcdYbiubX7WE

-- Dumped from database version 16.15 (Ubuntu 16.15-0ubuntu0.24.04.1)
-- Dumped by pg_dump version 16.15 (Ubuntu 16.15-0ubuntu0.24.04.1)

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: fraud_analyze; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.fraud_analyze (
    analyze_id integer NOT NULL,
    fraudtypeid integer NOT NULL,
    total_report integer DEFAULT 0 NOT NULL,
    total_loss_amount numeric(15,2) DEFAULT 0.00 NOT NULL,
    total_suspicious integer DEFAULT 0 NOT NULL,
    total_neutralized integer DEFAULT 0 NOT NULL,
    period_type character varying(10) NOT NULL,
    period_start date NOT NULL,
    period_end date NOT NULL,
    generated_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    CONSTRAINT chk_analytics_total CHECK (((total_report >= 0) AND (total_loss_amount >= (0)::numeric) AND (total_suspicious >= 0) AND (total_neutralized >= 0))),
    CONSTRAINT chk_period_date CHECK ((period_end > period_start)),
    CONSTRAINT chk_period_type CHECK (((period_type)::text = ANY ((ARRAY['Monthly'::character varying, 'Yearly'::character varying])::text[])))
);


--
-- Name: fraud_analyze_analyze_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.fraud_analyze ALTER COLUMN analyze_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.fraud_analyze_analyze_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: fraud_notification; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.fraud_notification (
    notif_id integer NOT NULL,
    staffid integer,
    reportid integer NOT NULL,
    notif_type character varying(50) NOT NULL,
    message text NOT NULL,
    is_read boolean DEFAULT false NOT NULL,
    created_at timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    notification_status character varying(20) DEFAULT 'Active'::character varying NOT NULL,
    resolved_at timestamp without time zone,
    CONSTRAINT chk_notification_status CHECK (((notification_status)::text = ANY ((ARRAY['Active'::character varying, 'Resolved'::character varying])::text[])))
);


--
-- Name: fraud_notification_notif_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.fraud_notification ALTER COLUMN notif_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.fraud_notification_notif_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: neutralized; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.neutralized (
    neutralizedid integer NOT NULL,
    notif_id integer NOT NULL,
    suspiciousid integer NOT NULL,
    caseid integer,
    action_taken text NOT NULL,
    staffid integer NOT NULL,
    neutralized_date timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    public_noted text
);


--
-- Name: neutralized_neutralizedid_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.neutralized ALTER COLUMN neutralizedid ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.neutralized_neutralizedid_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: fraud_analyze fraud_analyze_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.fraud_analyze
    ADD CONSTRAINT fraud_analyze_pkey PRIMARY KEY (analyze_id);


--
-- Name: fraud_notification fraud_notification_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.fraud_notification
    ADD CONSTRAINT fraud_notification_pkey PRIMARY KEY (notif_id);


--
-- Name: neutralized neutralized_caseid_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.neutralized
    ADD CONSTRAINT neutralized_caseid_key UNIQUE (caseid);


--
-- Name: neutralized neutralized_notif_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.neutralized
    ADD CONSTRAINT neutralized_notif_id_key UNIQUE (notif_id);


--
-- Name: neutralized neutralized_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.neutralized
    ADD CONSTRAINT neutralized_pkey PRIMARY KEY (neutralizedid);


--
-- Name: fraud_analyze uq_analytics_period; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.fraud_analyze
    ADD CONSTRAINT uq_analytics_period UNIQUE (fraudtypeid, period_type, period_start, period_end);


--
-- Name: neutralized fk_neutralized_notification; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.neutralized
    ADD CONSTRAINT fk_neutralized_notification FOREIGN KEY (notif_id) REFERENCES public.fraud_notification(notif_id);


ALTER TABLE ONLY public.fraud_notification
    ADD CONSTRAINT uq_report_notification_type
    UNIQUE (reportid, notif_type);


--
-- PostgreSQL database dump complete
--

\unrestrict 4hBh4hwq8m9fbePl8KWktcBwDp2Gy8e3CKy4wP1q08h8zRFuBL7vcdYbiubX7WE

